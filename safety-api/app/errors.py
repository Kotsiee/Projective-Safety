"""The contract's typed Error: every failure is {error, message, retryable} with a non-2xx status."""

from fastapi.responses import JSONResponse


def error(status: int, code: str, message: str, retryable: bool = False) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": code, "message": message, "retryable": retryable})
