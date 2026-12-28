// 서버가 전체를 정렬하는 표. 열의 serverSort 가 서버의 정렬 이름이고, 주소와 요청에 그 이름과 방향을 싣는다.
export function sortFrom(query, columns) {
  const sort = query.get("sort") || "";
  return columns.some((column) => column.serverSort === sort)
    ? { sort, direction: query.get("direction") === "desc" ? "desc" : "asc" } : { sort: "", direction: "" };
}

// CollectionGrid 의 sortControl
export const serverSortControl = (columns) => ({ sort, direction }, apply) => ({
  value: sort && `${columns.findIndex((column) => column.serverSort === sort)}:${direction === "desc" ? -1 : 1}`,
  onChange: (value) => {
    const [index, sign] = value.split(":");
    const column = columns[index];
    apply({ sort: column?.serverSort || "", direction: column ? (sign === "-1" ? "desc" : "asc") : "", page: 1 });
  },
});
