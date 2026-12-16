#!/usr/bin/env python3
"""Executable high-level Python Universal Conference client conformance probe."""

from ucr_sdk.conference import UniversalConferenceClient, UniversalConferenceHttpError


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(message)


calls = []


def fake_transport(path, token, body):
    calls.append((path, token, body))
    if path == "/v1/conferences":
        return {"conference": {"conference_id": "conference-1"}}
    if path == "/v1/conferences/metadata":
        return {"conference": {
            "conference_id": "conference-1",
            "revision": 2,
            "metadata": [{"key": "com.example.crm.customer_id", "value_b64": "ODQ="}],
        }}
    if path == "/v1/conferences/resolve":
        return {"conference": {"conference_id": "conference-1"}}
    if path == "/v1/participants/list":
        return {"participants": [{
            "external_user_id_b64": "dXNlci0x",
            "role": "attendee",
            "audio_muted": False,
            "camera_allowed": True,
            "publish_audio_allowed": True,
            "publish_video_allowed": True,
            "active": True,
            "screen_share_allowed": False,
        }]}
    if path == "/v1/participants/raised-hands":
        return {"external_user_ids_b64": ["dXNlci0x"]}
    if path == "/v1/capabilities":
        return {"capabilities": {
            "capabilities": [],
            "max_participants": 500,
            "browser_realtime_gateway": True,
            "production_webrtc": False,
            "turn": True,
            "recording": False,
            "horizontal_sfu": False,
            "audio": True,
            "video": True,
            "screen_share": True,
            "webinar": True,
            "rtmp": False,
            "codecs": ["ucr.media.audio.opus"],
        }}
    if path == "/v1/participants":
        return {
            "participant": {
                "external_user_id_b64": "dXNlci0x",
                "role": "attendee",
                "audio_muted": False,
                "camera_allowed": True,
                "publish_audio_allowed": True,
                "publish_video_allowed": True,
                "active": True,
                "screen_share_allowed": False,
            }
        }
    if path == "/v1/participant-devices":
        return {"device": {"external_user_id_b64": "dXNlci0x", "active": True}}
    if path == "/v1/join-grants":
        return {
            "grant": {
                "session_id": "session-1",
                "join_url": "https://join.example/#ucr_join=opaque",
                "expires_at_unix_ms": 1_700_000_900_000,
            }
        }
    if path == "/v1/attendance":
        raise UniversalConferenceHttpError(
            status=429,
            message="slow down",
            code="RATE_LIMITED",
            retryable=True,
            retry_after_ms=2500,
        )
    return {"acknowledgement": {"accepted": True}}


client = UniversalConferenceClient(
    "https://ucr.example",
    "machine-token",
    transport=fake_transport,
)
conference = client.create_conference(
    scope={"tenant_id": "tenant"},
    integration_id="integration",
    external_conference_id="event-1",
    idempotency_key="conference-1",
    mode="webinar",
    schedule={"starts_at_unix_ms": 1_700_000_000_000},
    metadata=[{"key": "com.example.crm.customer_id", "value": b"42"}],
)
require(conference["conference_id"] == "conference-1", "conference response drifted")

context = {
    "scope": {"tenant_id": "tenant"},
    "integration_id": "integration",
    "conference_id": "conference-1",
}
metadata_conference = client.set_conference_metadata(
    context,
    [{"key": "com.example.crm.customer_id", "value": b"84"}],
    "metadata-1",
)
require(metadata_conference["revision"] == 2, "metadata response drifted")
participant = client.ensure_participant(context, "user-1", "attendee", "participant-1")
require(participant["role"] == "attendee", "participant response drifted")
device = client.ensure_participant_device(context, "user-1", "device-1")
require(device["active"] is True, "participant device readiness was discarded")
grant = client.issue_join_grant(
    context,
    "user-1",
    900,
    "single_use",
    "join-1",
)
require("#ucr_join=" in grant["join_url"], "join URL boundary drifted")

resolved = client.resolve_conference(
    scope={"tenant_id": "tenant"},
    integration_id="integration",
    external_conference_id="event-1",
)
require(resolved["conference_id"] == "conference-1", "resolve response drifted")
participants = client.list_participants(context, 25)
require(len(participants) == 1 and participants[0]["role"] == "attendee", "participant list drifted")
raised_hands = client.list_raised_hands(context, 25)
require(raised_hands == ["dXNlci0x"], "raised-hands drifted")
capabilities = client.get_capabilities({"tenant_id": "tenant"}, "integration")
require(
    capabilities["browser_realtime_gateway"] is True
    and capabilities["production_webrtc"] is False,
    "capability truth drifted",
)
client.remove_participant(context, "user-1", "remove-1")

require(len(calls) == 10, "client performed hidden retries")
require(all(call[1] == "machine-token" for call in calls), "Bearer token transport drifted")
require(
    calls[0][2]["external_conference_id_b64"] == "ZXZlbnQtMQ==",
    "external conference ID encoding drifted",
)
require(
    calls[0][2]["metadata"][0]["value_b64"] == "NDI=",
    "create metadata byte encoding drifted",
)
require(
    calls[1][2]["metadata"][0]["value_b64"] == "ODQ="
    and calls[1][2]["idempotency_key"] == "metadata-1",
    "metadata update encoding or idempotency drifted",
)
require(
    calls[2][2]["external_user_id_b64"] == "dXNlci0x",
    "external user ID encoding drifted",
)

try:
    client.get_attendance(context, "user-1")
    raise SystemExit("canonical error was swallowed")
except UniversalConferenceHttpError as error:
    require(error.status == 429, "canonical HTTP status drifted")
    require(error.code == "RATE_LIMITED", "canonical error code drifted")
    require(error.retryable is True, "canonical retryability was discarded")
    require(error.retry_after_ms == 2500, "canonical retry delay was discarded")
    require("machine-token" not in str(error), "error diagnostics leaked machine token")

require(len(calls) == 11, "error path performed hidden retries")
require(calls[5][2]["external_conference_id_b64"] == "ZXZlbnQtMQ==", "resolve encoding drifted")
require(calls[6][2]["max_items"] == 25, "participant list bound drifted")
require(calls[7][2]["max_items"] == 25, "raised-hands bound drifted")
require(calls[9][2]["external_user_id_b64"] == "dXNlci0x", "remove participant encoding drifted")

try:
    UniversalConferenceClient._raise_for_error(302, {"redirect": "https://other.example"})
    raise SystemExit("redirect status was accepted as success")
except UniversalConferenceHttpError as redirect_error:
    require(redirect_error.status == 302, "redirect status was not preserved")

try:
    UniversalConferenceClient("http://public.example", "token")
    raise SystemExit("plaintext public base URL was accepted")
except ValueError:
    pass

try:
    client.update_participant(
        context,
        "user-1",
        "update-1",
        unsupported_permission=True,
    )
    raise SystemExit("unknown participant mutation field was accepted")
except ValueError:
    pass

from io import BytesIO

for unsafe_url in ("https://user:pass@ucr.example", "https://ucr.example?x=1",
                   "https://ucr.example/#fragment", "https://ucr.example:99999",
                   "https://ucr.example\\other"):
    try:
        UniversalConferenceClient(unsafe_url, "token")
        raise SystemExit("unsafe base URL was accepted")
    except ValueError:
        pass

for malformed in (b'{"ok":true,"ok":false}', b'[]', b'{"x":NaN}', b'x' * (2 * 1024 * 1024 + 1)):
    try:
        UniversalConferenceClient._read_json_response(BytesIO(malformed), 200)
        raise SystemExit("invalid response was accepted")
    except UniversalConferenceHttpError:
        pass
require(UniversalConferenceClient._read_json_response(BytesIO(b'{"ok":true}'), 200)["ok"] is True,
        "valid response rejected")

print("UCR_PYTHON_CONFERENCE_CLIENT_OK")
