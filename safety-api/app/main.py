"""safety-api: the node's FastAPI service. Routes land per prompt (N2 scan, N3 screen)."""

from fastapi import FastAPI

from app import auth

app = FastAPI(title="projective-safety", docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(auth.router)


@app.get("/healthz")
def healthz() -> dict[str, bool]:
    return {"ok": True}
