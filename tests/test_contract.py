import re
from pathlib import Path

import yaml
from openapi_spec_validator import validate

ROOT = Path(__file__).resolve().parent.parent
SPEC = yaml.safe_load((ROOT / "contract" / "openapi.yaml").read_text(encoding="utf-8"))
ROUTES = {
    "/healthz": "get",
    "/scan/file": "post",
    "/screen/image": "post",
    "/screen/video": "post",
    "/remux/video": "post",
    "/presidio/analyzer/analyze": "post",
    "/presidio/anonymizer/anonymize": "post",
}


def test_spec_is_valid_openapi():
    validate(SPEC)


def test_routes_match_the_node_surface():
    assert {p: next(iter(ops)) for p, ops in SPEC["paths"].items()} == ROUTES


def test_only_healthz_is_unauthenticated():
    assert SPEC["security"] == [{"bearer": []}]
    open_routes = {p for p, ops in SPEC["paths"].items() for op in ops.values() if op.get("security") == []}
    assert open_routes == {"/healthz"}


def test_verdicts_carry_the_envelope_and_never_200_an_error():
    envelope = SPEC["components"]["schemas"]["VerdictEnvelope"]["required"]
    assert envelope == ["verdict", "scores", "model", "version", "ms"]
    for path in ("/scan/file", "/screen/image", "/screen/video"):
        responses = SPEC["paths"][path]["post"]["responses"]
        ref = responses["200"]["content"]["application/json"]["schema"]["$ref"]
        schema = SPEC["components"]["schemas"][ref.rsplit("/", 1)[1]]
        assert schema["allOf"][0] == {"$ref": "#/components/schemas/VerdictEnvelope"}
        assert "error" not in str(schema["allOf"][1]["properties"]["verdict"]["enum"])
        assert {"401", "503"} <= responses.keys()


def test_gateway_routes_and_limits_match_the_contract():
    caddyfile = (ROOT / "gateway" / "Caddyfile").read_text(encoding="utf-8")
    proxied = {
        path: {"body_limit_bytes": int(size), "timeout_seconds": int(secs)}
        for path, secs, size in re.findall(r"handle (/\S+) \{[^}]*?import proxy \S+ (\d+)s (\d+)\n", caddyfile)
    }
    assert proxied == SPEC["x-gateway"]
    assert re.search(r"@healthz \{[^}]*path /healthz\n", caddyfile)
    assert {*proxied, "/healthz"} == set(ROUTES)
