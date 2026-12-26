"""NVD 동기화. 빠뜨리는 CVE 가 없는지를 실제 API 처럼 구간을 거르고 쪽을 나누는 대역으로 확인한다."""
import json
from datetime import timedelta

import pytest
from sqlalchemy import select

from swinventory.server.feeds.fetcher import FeedError
from swinventory.server.feeds.nvd import NvdFeed
from swinventory.server.repo import schema as S
from tests.server.feed_fakes import FakeTimer, FakeWeb, nvd_item, unavailable


@pytest.fixture
def web(clock):
    return FakeWeb(clock)


@pytest.fixture
def nvd(web):
    """시험을 짧게 하려고 한 쪽을 300건으로 줄인 NVD."""
    web.nvd.page_size = 300
    return web.nvd


@pytest.fixture
def sync(repo, clock, web):
    timer = web.nvd.timer = FakeTimer(clock)

    def run(api_key="", report=lambda done, total: None):
        return NvdFeed(repo, clock, web, timer, api_key).sync(report)

    return run


def fill(nvd, count, *, modified, start=1000, description="NVD description"):
    """게시일이 1분씩 늦은 CVE. 목록에서의 순서가 번호 순서와 같다."""
    numbers = [f"CVE-2026-{start + n}" for n in range(count)]
    for n, cve_id in enumerate(numbers):
        nvd.put(cve_id, modified=modified, published=modified - timedelta(days=30) + timedelta(minutes=n), description=description)
    return numbers


def missing(repo, numbers, description="NVD description"):
    t = S.vulnerability_cves
    with repo._engine.connect() as c:
        stored = dict(c.execute(select(t.c.cve_id, t.c.description)).all())
    return [n for n in numbers if stored.get(n) != description]


def status(repo):
    return next(row for row in repo.vulnerability_feed_status() if row["source"] == "nvd")


def test_first_sync_receives_cves_untouched_for_years(repo, clock, nvd, sync):
    nvd.put("CVE-2020-1472", modified=clock() - timedelta(days=700), published=clock() - timedelta(days=2300))
    result = sync()

    assert result.state == "ok"
    row = repo.vulnerability_detail("CVE-2020-1472")
    assert row["cvss_score"] == "9.8" and row["cvss_severity"] == "CRITICAL" and row["nvd_status"] == "Analyzed"
    assert row["references"] == [{"url": "https://vendor.example/CVE-2020-1472", "source": "cve@example.org"}]
    assert row["configurations"][0]["nodes"][0]["cpeMatch"][0]["vulnerable"] is True
    assert nvd.requests[0] == {"startIndex": "0", "resultsPerPage": "2000"}  # 기간 조건이 없어야 전체가 온다
    saved = status(repo)
    assert (saved["state"], saved["records"], saved["last_error"]) == ("ok", 1, "")
    assert saved["last_success_at"] == saved["last_attempt_at"] == "2026-11-05T00:00:00.000000Z"


def test_every_page_is_stored_and_reported(repo, clock, nvd, sync):
    numbers = fill(nvd, 950, modified=clock() - timedelta(days=5))
    seen = []
    assert sync(report=lambda done, total: seen.append((done, total))).state == "ok"
    assert missing(repo, numbers) == []
    assert seen == [(300, 950), (600, 950), (900, 950), (950, 950)]
    assert status(repo)["records"] == 950


@pytest.mark.parametrize("skew", [timedelta(0), timedelta(minutes=-5), timedelta(days=-200)])
def test_an_interrupted_download_continues_and_keeps_changes_made_meanwhile(repo, clock, nvd, sync, skew):
    """받다가 끊긴 뒤 이어받아도, 그 사이에 나오거나 바뀐 CVE 를 다음 구간이 메운다. NVD 의 시계가 우리보다 늦어도 같다."""
    nvd.skew = skew
    numbers = fill(nvd, 900, modified=clock() + skew - timedelta(days=5))

    def down(number):
        if number >= 3:
            raise unavailable()

    nvd.before_answer = down
    assert sync().state == "failed"
    assert status(repo)["state"] == "failed" and status(repo)["records"] == 600 and status(repo)["last_success_at"] is None
    assert len(missing(repo, numbers)) == 300, "받은 쪽까지는 남아 있어야 한다"

    clock.advance(hours=3)
    nvd.put("CVE-2026-9999", modified=clock() + skew)
    nvd.put(numbers[0], modified=clock() + skew, description="받은 뒤에 고친 설명")
    clock.advance(hours=3)

    def bounded(number):
        assert number < 20, "끝나지 않는다"

    nvd.before_answer = bounded
    nvd.requests.clear()
    assert sync().state == "ok"
    assert nvd.requests[0]["startIndex"] == "600", "처음부터 다시 받지 않는다"
    assert missing(repo, [*numbers[1:], "CVE-2026-9999"]) == [] and missing(repo, numbers[:1], "받은 뒤에 고친 설명") == []
    assert status(repo)["records"] == 901


def test_a_killed_run_leaves_a_state_that_says_so(repo, clock, nvd, sync):
    """실행 도중 프로세스가 죽으면 끝맺는 기록이 없다. 마지막으로 저장한 쪽의 기록이 그 사실을 말해야 한다."""
    fill(nvd, 700, modified=clock() - timedelta(days=5))

    def killed(number):
        if number == 3:
            raise KeyboardInterrupt

    nvd.before_answer = killed
    with pytest.raises(KeyboardInterrupt):
        sync()
    saved = status(repo)
    assert (saved["state"], saved["records"], saved["last_success_at"]) == ("partial", 600, None)
    assert "이어서 받습니다" in saved["last_error"]
    nvd.before_answer = lambda number: None
    assert sync().state == "ok" and status(repo)["last_error"] == ""


def test_later_syncs_only_ask_for_changes_since_the_last_one(repo, clock, nvd, sync):
    fill(nvd, 300, modified=clock() - timedelta(days=5))
    sync()
    clock.advance(days=1)
    nvd.put("CVE-2026-1005", modified=clock() - timedelta(hours=20), description="고친 설명")
    nvd.requests.clear()
    assert sync().state == "ok"
    assert [(r["lastModStartDate"], r["lastModEndDate"]) for r in nvd.requests] == [
        ("2026-11-04T23:00:00.000+00:00", nvd.requests[0]["lastModEndDate"])]
    assert repo.vulnerability_detail("CVE-2026-1005")["description"] == "고친 설명"
    assert status(repo)["records"] == 300


@pytest.mark.parametrize("already_read", [10, 250])
def test_cves_modified_again_while_reading_do_not_hide_their_neighbours(repo, clock, nvd, sync, already_read):
    """읽은 CVE 가 다시 수정되면 구간에서 빠져 목록이 당겨진다. 쪽 번호만 믿으면 그만큼 건너뛴다."""
    fill(nvd, 900, modified=clock() - timedelta(days=5), description="옛 설명")
    sync()
    clock.advance(days=1)
    numbers = fill(nvd, 900, modified=clock() - timedelta(hours=2))
    asked = len(nvd.requests)

    def modify(number):
        if number == asked + 3:
            for cve_id in numbers[:already_read]:
                nvd.put(cve_id, modified=clock())

    nvd.before_answer = modify
    assert sync().state == "ok"
    assert missing(repo, numbers) == []


def test_a_gap_longer_than_the_nvd_limit_is_split(repo, clock, nvd, sync):
    numbers = fill(nvd, 1, modified=clock())
    sync()
    for n in range(8):
        clock.advance(days=50)
        numbers += fill(nvd, 1, modified=clock(), start=2000 + n)
    nvd.requests.clear()
    assert sync().state == "ok"
    assert len(nvd.requests) == 4, "400일은 네 구간이다(대역이 120일보다 긴 구간을 거절한다)"
    assert missing(repo, numbers) == []


def test_a_list_that_keeps_changing_is_left_for_the_next_run(repo, clock, nvd, sync):
    """NVD 가 수십만 건을 한꺼번에 고치는 날이 있다. 끝없이 되돌아가지 않고 읽은 데까지 남긴다."""
    fill(nvd, 9000, modified=clock() - timedelta(days=5), description="옛 설명")
    sync()
    clock.advance(days=1)
    numbers = fill(nvd, 9000, modified=clock() - timedelta(hours=2))
    left, asked = iter(numbers), len(nvd.requests)

    def bulk_edit(number):
        for _ in range(250 if number > asked + 50 else 0):
            nvd.put(next(left), modified=clock())

    nvd.before_answer = bulk_edit
    result = sync()
    assert result.state == "partial" and "다음 실행" in result.error
    assert len(nvd.requests) - asked < 80
    assert status(repo)["state"] == "partial" and status(repo)["last_error"] == result.error

    nvd.before_answer = lambda number: None
    clock.advance(hours=1)
    assert sync().state == "ok"
    assert missing(repo, numbers) == []


def test_a_few_changes_per_page_do_not_stop_the_download(repo, clock, nvd, sync):
    fill(nvd, 1500, modified=clock() - timedelta(days=5), description="옛 설명")
    sync()
    clock.advance(days=1)
    numbers = fill(nvd, 1500, modified=clock() - timedelta(hours=2))
    left, asked = iter(numbers), len(nvd.requests)
    nvd.before_answer = lambda number: [nvd.put(next(left), modified=clock()) for _ in range(20)]
    assert sync().state == "ok"
    assert len(nvd.requests) - asked < 20, "쪽마다 처음으로 되돌아가면 훨씬 많아진다"
    nvd.before_answer = lambda number: None
    clock.advance(hours=1)
    assert sync().state == "ok"
    assert missing(repo, numbers) == []


def test_a_change_that_shows_up_late_is_still_received(repo, clock, nvd, sync):
    """수정 시각은 지난 구간에 들지만 그 구간을 받을 때는 아직 보이지 않던 CVE."""
    sync()
    clock.advance(minutes=30)
    nvd.put("CVE-2026-9999", modified=clock() - timedelta(minutes=40))
    assert sync().state == "ok"
    assert missing(repo, ["CVE-2026-9999"]) == []


def test_our_clock_ahead_of_nvd_does_not_open_a_hole(repo, clock, nvd, sync):
    nvd.skew = timedelta(hours=-5)
    fill(nvd, 3, modified=clock() - timedelta(days=5))
    assert sync().state == "ok"
    clock.advance(hours=1)
    nvd.put("CVE-2026-9999", modified=clock() + nvd.skew)
    clock.advance(hours=1)
    assert sync().state == "ok"
    assert missing(repo, ["CVE-2026-9999"]) == []


def test_our_clock_set_back_still_asks_for_a_valid_window(repo, clock, nvd, sync):
    nvd.put("CVE-2026-1000", modified=clock())
    sync()
    clock.advance(days=-2)
    assert sync().state == "ok", "대역은 시작이 끝보다 늦은 구간을 거절한다"


@pytest.mark.parametrize("saved", ["", "test-window-1", json.dumps({"scope": "modified_window_120d", "window_start": "2026-07-08T00:00:00.000000Z",
    "window_end": "2026-11-04T00:00:00.000000Z", "complete": True})])
def test_an_unknown_cursor_starts_over_from_everything(repo, clock, nvd, sync, saved):
    """최근 120일만 받던 버전의 커서에서 이어 가면 그 이전 CVE 가 계속 빠진다."""
    repo.record_vulnerability_feed("nvd", "ok", "2026-11-04T00:00:00.000000Z", "2026-11-04T00:00:00.000000Z", "", saved, 5)
    nvd.put("CVE-2020-1472", modified=clock() - timedelta(days=700))
    assert sync().state == "ok"
    assert missing(repo, ["CVE-2020-1472"]) == [] and status(repo)["records"] == 1


def test_a_page_and_its_cursor_are_saved_together(repo, clock, nvd, sync, monkeypatch):
    """커서만 앞서가면 저장하지 못한 쪽을 영영 받지 않는다."""
    numbers = fill(nvd, 700, modified=clock() - timedelta(days=5))
    record, calls = repo.record_vulnerability_feed, []

    def fail_second(source, state, *args, **kwargs):
        calls.append(state)
        if len(calls) == 2:
            raise RuntimeError("커서를 저장하지 못함")
        record(source, state, *args, **kwargs)

    monkeypatch.setattr(repo, "record_vulnerability_feed", fail_second)
    result = sync()
    assert result.state == "failed" and "서버 로그" in result.error
    assert len(missing(repo, numbers)) == 400
    assert sync().state == "ok" and missing(repo, numbers) == []


@pytest.mark.parametrize("api_key, limit", [("", 5), ("test-key", 50)])
def test_requests_stay_under_the_nvd_rate_limit(clock, nvd, sync, api_key, limit):
    nvd.page_size = 5
    fill(nvd, 5 * limit * 3, modified=clock() - timedelta(days=5))
    assert sync(api_key).state == "ok"
    starts = nvd.started_at
    assert len(starts) > limit * 2
    assert max(sum(1 for other in starts if start <= other < start + 30) for start in starts) <= limit
    assert starts[-1] - starts[0] < 30 * len(starts) / limit * 2, "한도보다 지나치게 느리지도 않다"


@pytest.mark.parametrize("error", [unavailable(), FeedError("잦은 요청", status=403), FeedError("느림", retryable=True)])
def test_a_passing_outage_is_waited_out(repo, clock, nvd, sync, error):
    numbers = fill(nvd, 700, modified=clock() - timedelta(days=5))

    def stumble(number):
        if number in (2, 3):
            raise error

    nvd.before_answer = stumble
    assert sync().state == "ok" and missing(repo, numbers) == []


@pytest.mark.parametrize("api_key, advice", [("secret-key", "SWINV_NVD_API_KEY)가 맞는지"), ("", "API 키를 설정")])
def test_a_refused_key_is_explained_without_showing_it(repo, nvd, sync, caplog, api_key, advice):
    nvd.before_answer = lambda number: (_ for _ in ()).throw(FeedError("services.nvd.nist.gov 가 오류를 돌려줬습니다(HTTP 404).", status=404))
    result = sync(api_key)
    assert result.state == "failed" and advice in result.error and "404" in result.error
    assert status(repo)["last_error"] == result.error
    assert nvd.headers[0] == ({"apiKey": api_key} if api_key else {})
    assert not api_key or api_key not in caplog.text + json.dumps(repo.vulnerability_feed_status())
    assert "NVD 동기화 실패" in caplog.text


@pytest.mark.parametrize("change", [{"totalResults": "1"}, {"totalResults": -1}, {"startIndex": None}, {"vulnerabilities": {}},
                                    {"vulnerabilities": [{"cve": {"id": "CVE-26-1"}}]}, {"vulnerabilities": [None]}])
def test_an_unreadable_page_is_not_stored(repo, clock, web, nvd, sync, change):
    nvd.put("CVE-2026-1000", modified=clock())
    answer = web.nvd.answer
    web.nvd.answer = lambda params, headers: {**answer(params, headers), **change}
    result = sync()
    assert result.state == "failed" and "응답" in result.error
    assert repo.vulnerability_detail("CVE-2026-1000") is None and status(repo)["data_version"] == ""


@pytest.mark.parametrize("number", [1, 3])
def test_an_empty_answer_is_not_the_end_of_the_first_download(repo, clock, nvd, sync, number):
    """NVD 가 비어 있을 수는 없다. 다 받은 것으로 치면 그 뒤로는 수정분만 받아 나머지 CVE 를 영영 받지 못하고, Windows 는 걸린 것이 없는 것으로 보인다."""
    numbers = fill(nvd, 950, modified=clock() - timedelta(days=5))
    answer = nvd.answer
    nvd.answer = lambda params, headers: {**answer(params, headers), **({"totalResults": 0, "vulnerabilities": []} if len(nvd.requests) == number else {})}
    assert sync().state == "failed" and status(repo)["last_success_at"] is None and "빈 목록" in status(repo)["last_error"]
    assert sync().state == "ok" and missing(repo, numbers) == []


def test_odd_optional_fields_do_not_block_the_rest(repo, clock, nvd, sync):
    """부가 정보가 어긋난 CVE 하나 때문에 그 쪽에서 영영 멈추면 안 된다."""
    nvd.put("CVE-2026-1000", modified=clock())
    nvd.cves["CVE-2026-1001"] = {"cve": {"id": "CVE-2026-1001", "descriptions": "없음", "metrics": [], "references": [None, {"url": "javascript:alert(1)"}],
                                         "configurations": None, "published": 5, "lastModified": "모름", "vulnStatus": None}}
    nvd.cves["CVE-2026-1002"] = {"cve": {"id": "CVE-2026-1002", "descriptions": [{"lang": "en", "value": "널\x00 서로게이트\ud800 끝"}],
                                         "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": "높음", "baseSeverity": 3}}]}}}
    nvd.times |= {"CVE-2026-1001": nvd.times["CVE-2026-1000"], "CVE-2026-1002": nvd.times["CVE-2026-1000"]}
    assert sync().state == "ok"
    first, second = repo.vulnerability_detail("CVE-2026-1001"), repo.vulnerability_detail("CVE-2026-1002")
    assert (first["description"], first["references"], first["configurations"], first["published_at"]) == ("", [], [], None)
    assert (second["description"], second["cvss_score"], second["cvss_severity"]) == ("널 서로게이트 끝", None, None)


@pytest.mark.parametrize("metrics, expected", [
    ({}, (None, None)),
    ({"cvssMetricV2": [{"baseSeverity": "HIGH", "cvssData": {"baseScore": 7.5}}]}, ("7.5", "HIGH")),
    ({"cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}},
                        {"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}],
      "cvssMetricV2": [{"baseSeverity": "LOW", "cvssData": {"baseScore": 1.0}}]}, ("9.8", "CRITICAL")),
])
def test_score_comes_from_the_newest_cvss_and_the_primary_source(repo, clock, nvd, sync, metrics, expected):
    nvd.put("CVE-2026-1000", modified=clock())
    nvd.cves["CVE-2026-1000"]["cve"]["metrics"] = metrics
    sync()
    row = repo.vulnerability_detail("CVE-2026-1000")
    assert (row["cvss_score"], row["cvss_severity"]) == expected and row["cvss_metrics"] == metrics


def test_the_fake_record_matches_the_real_shape(clock):
    """대역의 레코드가 실제 NVD 레코드에서 쓰는 이름을 그대로 쓰는지 표본 하나로 맞춘다."""
    cve = nvd_item("CVE-2026-1000", modified=clock(), published=clock())["cve"]
    assert cve["lastModified"] == "2026-11-05T00:00:00.000", "시간대 표기가 없다"
    assert {"id", "published", "lastModified", "vulnStatus", "descriptions", "metrics", "references", "configurations"} <= cve.keys()
