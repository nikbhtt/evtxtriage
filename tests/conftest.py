from datetime import datetime, timedelta, timezone

import pytest

from evtxtriage.events import Event

T0 = datetime(2026, 11, 2, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def ev():
    counter = {"n": 0}

    def make(eid, minutes=0.0, host="srv01", channel="Security", **data):
        counter["n"] += 1
        return Event(T0 + timedelta(minutes=minutes), eid, host, channel,
                     {k: str(v) for k, v in data.items()}, str(counter["n"]))

    return make
