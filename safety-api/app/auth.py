"""Bearer check for the gateway's forward_auth. Caddy can't compare in constant time, so it asks here."""

import hmac
import os

from fastapi import APIRouter, Header, Response

from app.errors import error

_token = os.environ.get("SAFETY_NODE_TOKEN", "")
if not _token:
    # An empty token would make "Bearer " a valid credential.
    raise RuntimeError("SAFETY_NODE_TOKEN is unset or empty")
_expected = f"Bearer {_token}".encode()

router = APIRouter()


def authorized(header: str) -> bool:
    return hmac.compare_digest(header.encode(), _expected)


@router.get("/auth")
def auth(authorization: str = Header(default="")) -> Response:
    if authorized(authorization):
        return Response(status_code=204)
    return error(401, "unauthorized", "Missing or invalid bearer token.")
