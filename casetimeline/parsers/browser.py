"""Chrome (also Edge and Brave) and Firefox history."""
from ..event import Event, from_chrome, from_unix
from .sqlite_copy import open_copy


def chrome(path, context):
    with open_copy(path) as db:
        for row, when, url, title in db.execute(
                "SELECT visits.id, visit_time, urls.url, urls.title "
                "FROM visits JOIN urls ON visits.url = urls.id"):
            yield Event(from_chrome(when), "browser", "visited", "",
                        f"{url} ({title})" if title else url, f"visits row {row}")
        for row, when, target, source in db.execute(
                "SELECT id, start_time, target_path, tab_url FROM downloads"):
            yield Event(from_chrome(when), "download", "started", "",
                        f"{target} from {source or 'unknown page'}", f"downloads row {row}")


def firefox(path, context):
    with open_copy(path) as db:
        for row, when, url, title in db.execute(
                "SELECT v.id, v.visit_date, p.url, p.title "
                "FROM moz_historyvisits v JOIN moz_places p ON v.place_id = p.id "
                "WHERE v.visit_date IS NOT NULL"):
            yield Event(from_unix(when / 1_000_000), "browser", "visited", "",
                        f"{url} ({title})" if title else url, f"moz_historyvisits row {row}")
