from canarypulse.ingest.loader import History, review
from canarypulse.ingest.models import Event
from canarypulse.ingest.normalize import Places, network_for

AWS = {
    "prefixes": [
        {"ip_prefix": "3.16.0.0/14", "region": "us-east-2", "service": "AMAZON"},
        {"ip_prefix": "3.16.0.0/14", "region": "us-east-2", "service": "EC2"},
        {"ip_prefix": "18.216.0.0/14", "region": "us-east-2", "service": "AMAZON"},
        {"ip_prefix": "52.94.0.0/22", "region": "eu-west-1", "service": "AMAZON"},
    ]
}
DAY = 86400000


def test_addresses_inside_a_provider_are_one_place_per_region():
    places = Places.load(AWS, {"203.0.113.0/24": "office", "3.17.5.0/24": "our-nat"})
    assert places.label("3.18.44.7") == "aws:us-east-2"
    assert places.label("18.217.200.1") == "aws:us-east-2"
    assert places.label("52.94.1.9") == "aws:eu-west-1"
    # The owner's own names win, and unknown addresses keep the /24 default.
    assert places.label("3.17.5.20") == "our-nat"
    assert places.label("203.0.113.77") == "office"
    assert places.label("198.51.100.9") is None
    assert places.label("cloudformation.amazonaws.com") is None


def test_github_runners_are_one_place():
    meta = {"actions": ["20.81.0.0/16", "2603:1030::/32"], "web": ["140.82.112.0/20"]}
    places = Places.load(AWS, github_meta=meta)
    assert places.label("20.81.143.7") == "github:actions"
    assert places.label("140.82.112.5") is None
    assert places.label("3.18.44.7") == "aws:us-east-2"


def job(day, address, n):
    return Event(
        event_id=f"e{day}-{n}",
        actor=f"session-{day}-{n}",
        role_arn="arn:aws:iam::111122223333:role/hourly-job",
        event_time=day * DAY + n * 3600000,
        ingest_time=day * DAY + n * 3600000,
        service="logs.amazonaws.com",
        api="DescribeLogGroups",
        source_ip=address,
        network=network_for(address),
    )


def test_a_job_inside_the_provider_stops_looking_like_a_new_network_every_run():
    """The pattern real CloudTrail showed: one hourly job, a different /24 on every run."""
    history = [job(day, f"3.{16 + day % 4}.{day}.{n}", n) for day in range(10) for n in range(6)]
    today = [job(10, f"18.{216 + n % 4}.{n}.9", n) for n in range(6)]
    review(today, history)
    assert all(e.new_network for e in today)  # the /24 default: new place on every run

    history = [job(day, f"3.{16 + day % 4}.{day}.{n}", n) for day in range(10) for n in range(6)]
    today = [job(10, f"18.{216 + n % 4}.{n}.9", n) for n in range(6)]
    review(today, history, places=Places.load(AWS))
    assert not any(e.new_network for e in today)
    assert {e.network for e in today} == {"aws:us-east-2"}

    # The same role from the provider's ranges in another region is still new.
    away = [job(10, "52.94.1.9", 1)]
    history = [job(day, f"3.{16 + day % 4}.{day}.{n}", n) for day in range(10) for n in range(6)]
    review(away, history, places=Places.load(AWS))
    assert away[0].new_network == 1 and isinstance(History(), History)
