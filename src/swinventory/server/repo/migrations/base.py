"""스키마 버전 관리.

새 DB 는 metadata 로 최신 구조를 바로 만든다. 기존 DB 는 두 단계로 맞춘다.

1. 값을 잃지 않는 변경(빠진 테이블·열·색인, 비울 수 있게 된 열, 모델에서 없앤 외래 키, 번호를 다시 쓰지 않게 한 테이블)은
   metadata 와 비교해 자동으로 맞춘다. 영역마다 ALTER 문을 쓰지 않는다.
2. 값 이관·형식 변경·열 제거처럼 비교만으로 알 수 없는 변경은 Migration 하나로 적는다. 적용한 번호를
   schema_migrations 에 남겨 한 번만 실행한다.

전체가 트랜잭션 하나이고 시작할 때 DB 잠금을 잡는다. 여러 프로세스가 동시에 처음 기동해도 한쪽만 실행한다.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Callable, ClassVar, Iterator, Sequence

from sqlalchemy import Column, Connection, Engine, MetaData, Table, Text, inspect, literal, text
from sqlalchemy.schema import CreateColumn, CreateTable
from sqlalchemy.types import TypeDecorator

from swinventory.server.timeutil import normalize_ts

_LOCK_KEY = 0x73776E7631  # PostgreSQL advisory lock 번호. 호스트별 적재 잠금(해시)과 겹치지 않는 고정값
_HISTORY = "schema_migrations"


class SchemaTooNewError(RuntimeError):
    """이 서버보다 새 버전이 만든 DB 다. 옛 서버가 쓰면 새 열의 값이 비므로 기동하지 않는다."""


class Migration(ABC):
    """기존 DB 에 한 번만 적용하는 변경. 새 DB 에서는 실행하지 않고 적용한 것으로 기록한다.

    기록이 없던 시절의 DB 에서도 돌기 때문에, 이미 바뀐 구조를 만나면 아무 일도 하지 않아야 한다.
    """

    version: ClassVar[int]
    name: ClassVar[str]

    @abstractmethod
    def apply(self, conn: Connection) -> None: ...


class SchemaManager:
    def __init__(self, engine: Engine, metadata: MetaData, migrations: Sequence[Migration],
                 clock: Callable[[], str] = lambda: normalize_ts(datetime.now(timezone.utc)),
                 check: Callable[[Connection], None] = lambda conn: None, settle: Callable[[Connection], None] = lambda conn: None):
        self._engine = engine
        self._metadata = metadata
        self._migrations = sorted(migrations, key=lambda m: m.version)
        self._clock = clock
        self._check = check  # 값을 읽는 이관보다 먼저, 이 DB 를 읽을 수 있는지 본다
        self._settle = settle  # 구조를 다 맞춘 뒤 같은 트랜잭션에서 값을 맞추는 마지막 단계

    def upgrade(self) -> None:
        with self._exclusive() as conn:
            existing = set(inspect(conn).get_table_names())
            applied = self._applied(conn) if _HISTORY in existing else set()
            unknown = applied - {m.version for m in self._migrations}
            if unknown:
                raise SchemaTooNewError(f"이 DB 는 더 새 버전의 서버가 만들었습니다(스키마 {max(unknown)}). 서버를 그 버전 이상으로 올리세요.")
            fresh = not existing & (set(self._metadata.tables) - {_HISTORY})
            self._metadata.create_all(conn)
            if not fresh:
                self._add_missing(conn, existing)
            self._check(conn)
            for migration in self._migrations:
                if migration.version in applied:
                    continue
                if not fresh:
                    migration.apply(conn)
                conn.execute(self._metadata.tables[_HISTORY].insert().values(
                    version=migration.version, name=migration.name, applied_at=self._clock()))
            self._settle(conn)

    @contextmanager
    def _exclusive(self) -> Iterator[Connection]:
        with self._engine.connect() as conn:
            if conn.dialect.name == "postgresql":
                with conn.begin():
                    conn.execute(text("SET LOCAL statement_timeout = 0"))  # 큰 테이블의 색인 생성은 요청 제한보다 오래 걸린다
                    conn.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _LOCK_KEY})
                    yield conn
                return
            # SQLite 의 테이블 재작성은 참조 검사를 꺼야 한다. 이 설정은 트랜잭션 안에서 바꿀 수 없어 밖에서 끄고 되돌린다.
            checked = conn.exec_driver_sql("PRAGMA foreign_keys").scalar()
            conn.exec_driver_sql("PRAGMA foreign_keys=OFF")
            conn.commit()
            try:
                with conn.begin():
                    conn.exec_driver_sql("BEGIN IMMEDIATE")  # 읽기 전에 쓰기 잠금을 잡아 두 기동이 같은 상태를 보지 않게 한다
                    yield conn
            finally:
                conn.exec_driver_sql(f"PRAGMA foreign_keys={int(checked)}")
                conn.commit()

    def _applied(self, conn: Connection) -> set[int]:
        return {row[0] for row in conn.execute(text(f"SELECT version FROM {_HISTORY}"))}

    def _add_missing(self, conn: Connection, existing: set[str]) -> None:
        inspector = inspect(conn)
        names = sorted(existing & set(self._metadata.tables))
        described = {key[1]: {c["name"]: c for c in found} for key, found in inspector.get_multi_columns(filter_names=names).items()}
        columns = {name: {c: found["nullable"] for c, found in described[name].items()} for name in described}
        indexes = {key[1]: {i["name"] for i in found} for key, found in inspector.get_multi_indexes(filter_names=names).items()}
        references = {key[1]: {(tuple(f["constrained_columns"]), f["referred_table"]): f["name"] for f in found}
                      for key, found in inspector.get_multi_foreign_keys(filter_names=names).items()}
        for name in names:
            table = self._metadata.tables[name]
            for column in table.columns:
                if column.name not in columns[name]:
                    conn.execute(text(self._add_column_sql(conn, table, column)))
            widened = [column.name for column in table.columns if self._is_unlimited(column) and column.name in described[name]
                       and getattr(described[name][column.name]["type"], "length", None)]
            required = [column.name for column in table.columns if column.nullable and columns[name].get(column.name) is False]
            wanted = {(tuple(c.name for c in key.columns), key.referred_table.name) for key in table.foreign_key_constraints}
            unlinked = [constraint for key, constraint in references.get(name, {}).items() if key not in wanted]
            if conn.dialect.name == "sqlite" and (widened or required or unlinked or self._reuses_numbers(conn, table)):
                self._rebuild(conn, table)
                indexes[name] = set()  # 옛 테이블과 함께 지워졌다
            else:
                for column in widened:
                    conn.execute(text(f"ALTER TABLE {name} ALTER COLUMN {column} TYPE TEXT"))
                for column in required:
                    conn.execute(text(f"ALTER TABLE {name} ALTER COLUMN {column} DROP NOT NULL"))
                for constraint in unlinked:
                    conn.execute(text(f"ALTER TABLE {name} DROP CONSTRAINT {conn.dialect.identifier_preparer.quote(constraint)}"))
            for index in table.indexes:
                if index.name not in indexes.get(name, set()):
                    index.create(conn)

    @staticmethod
    def _is_unlimited(column: Column) -> bool:
        """길이 제한이 없는 글자 열인가. 암호화하는 열(TypeDecorator)은 안에 든 형식으로 본다."""
        kind = column.type.impl_instance if isinstance(column.type, TypeDecorator) else column.type
        return isinstance(kind, Text)

    @staticmethod
    def _reuses_numbers(conn: Connection, table: Table) -> bool:
        """모델은 지운 번호를 다시 쓰지 않기로 했는데 SQLite 의 테이블은 아직 다시 쓰는가. inspect 는 이 설정을 알려 주지 않는다."""
        if not table.dialect_options["sqlite"]["autoincrement"]:
            return False
        return "AUTOINCREMENT" not in conn.execute(text("SELECT sql FROM sqlite_master WHERE name = :name"), {"name": table.name}).scalar_one()

    @staticmethod
    def _rebuild(conn: Connection, table: Table) -> None:
        """SQLite 는 열의 제약을 바꾸지 못하므로 지금 모델의 구조로 새로 만들어 행을 옮긴다(공식 문서의 절차).

        모델에서 없앤 열도 옮긴다. 그 값을 옮기고 열을 지우는 이관은 이 뒤에 실행된다."""
        name, temporary = table.name, f"{table.name}__new"
        removed = [column for column in inspect(conn).get_columns(name) if column["name"] not in table.columns]
        ddl = str(CreateTable(table).compile(dialect=conn.dialect))
        conn.exec_driver_sql(ddl.replace(f"CREATE TABLE {name}", f"CREATE TABLE {temporary}", 1))
        for column in removed:
            conn.exec_driver_sql(f"ALTER TABLE {temporary} ADD COLUMN {column['name']} {column['type'].compile(dialect=conn.dialect)}")
        if table.dialect_options["sqlite"]["autoincrement"]:  # 지운 번호까지 센 자리를 잇는다. 그대로 두면 남은 행부터 다시 센다
            conn.exec_driver_sql(f"INSERT INTO sqlite_sequence SELECT '{temporary}', seq FROM sqlite_sequence WHERE name = '{name}'")
        columns = ", ".join([*table.columns.keys(), *(column["name"] for column in removed)])
        conn.exec_driver_sql(f"INSERT INTO {temporary} ({columns}) SELECT {columns} FROM {name}")
        conn.exec_driver_sql(f"DROP TABLE {name}")
        conn.exec_driver_sql(f"ALTER TABLE {temporary} RENAME TO {name}")
        broken = conn.exec_driver_sql(f"PRAGMA foreign_key_check({name})").first()
        if broken:
            raise RuntimeError(f"{name}: 옮긴 뒤 참조가 맞지 않는다({broken})")

    @staticmethod
    def _add_column_sql(conn: Connection, table: Table, column: Column) -> str:
        """기존 행을 채울 기본값까지 담은 ALTER 문. 모델의 파이썬 기본값도 DB 기본값으로 옮긴다."""
        default = column.server_default.arg if column.server_default is not None else None
        if default is None and column.default is not None and column.default.is_scalar:
            # 암호화하는 열의 기본값은 빈 값이라 평문으로 둔다
            value = literal(column.default.arg, Text() if isinstance(column.type, TypeDecorator) else column.type).compile(dialect=conn.dialect, compile_kwargs={"literal_binds": True})
            default = text(str(value))
        if default is None and not column.nullable:
            raise RuntimeError(f"{table.name}.{column.name}: 기존 테이블에 더하는 필수 열에는 기본값이 있어야 한다")
        added = Column(column.name, column.type, nullable=column.nullable, server_default=default)
        Table(table.name, MetaData(), added)  # 열 정의를 렌더링하려면 테이블에 속해야 한다
        sql = f"ALTER TABLE {conn.dialect.identifier_preparer.format_table(table)} ADD COLUMN {CreateColumn(added).compile(dialect=conn.dialect)}"
        for key in column.foreign_keys:
            sql += f" REFERENCES {key.column.table.name}({key.column.name})"
        return sql
