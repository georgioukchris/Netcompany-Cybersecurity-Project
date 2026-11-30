"""Minimal stand-in for FastAPI, used ONLY when FastAPI is not installed (offline sandbox).

It lets the test-suite import main.py and call the real endpoint functions and dependencies
directly (no HTTP layer). Routing, validation and dependency injection are NOT emulated:
each test passes the dependency result explicitly, exactly as FastAPI would after running
the same dependency function. With FastAPI installed (CI), the real package is used instead.
"""
import sys
import types


def install():
    try:
        import fastapi  # noqa: F401
        return False
    except ImportError:
        pass
    from starlette import concurrency, responses, staticfiles
    from starlette.middleware import cors, trustedhost
    from starlette.requests import Request

    fa = types.ModuleType("fastapi")

    class HTTPException(Exception):
        def __init__(self, status_code, detail=None, headers=None):
            super().__init__(detail)
            self.status_code, self.detail, self.headers = status_code, detail, headers

    class FastAPI:
        def __init__(self, *a, **k):
            self.routes = []
            self.middlewares = []
            self.mounts = []

        def _route(self, method):
            def deco_factory(path, **kw):
                def deco(fn):
                    self.routes.append((method, path, fn, kw.get("dependencies", [])))
                    return fn
                return deco
            return deco_factory

        def include_router(self, router, **kw):
            self.routes.extend(router.routes)

        def __getattr__(self, name):
            if name in ("get", "post", "patch", "delete", "put"):
                return self._route(name.upper())
            raise AttributeError(name)

        def exception_handler(self, *_):
            return lambda fn: fn

        def middleware(self, kind):
            def deco(fn):
                self.middlewares.append(("http", fn.__name__))
                return fn
            return deco

        def add_middleware(self, cls, *a, **k):
            self.middlewares.append(("class", cls.__name__))

        def mount(self, path, *a, **k):
            self.mounts.append((path, k.get("name")))

    class _Marker:
        def __init__(self, dependency=None, **kw):
            self.dependency = dependency

    class APIRouter(FastAPI):
        """Records routes like FastAPI; include_router copies them into the app."""

    fa.FastAPI, fa.APIRouter, fa.HTTPException, fa.Request = FastAPI, APIRouter, HTTPException, Request
    fa.Depends = lambda dep=None: _Marker(dep)
    fa.Header = lambda default=None, **kw: default
    sub = {
        "fastapi.responses": responses, "fastapi.staticfiles": staticfiles,
        "fastapi.middleware": types.ModuleType("fastapi.middleware"),
        "fastapi.middleware.cors": cors, "fastapi.middleware.trustedhost": trustedhost,
    }
    sys.modules["fastapi"] = fa
    sys.modules.update(sub)
    sys.modules["starlette.concurrency"] = concurrency
    # google-genai is not installed either: the AI call is always mocked in tests.
    google = sys.modules.setdefault("google", types.ModuleType("google"))
    genai = types.ModuleType("google.genai")
    genai.Client = object
    genai.types = types.SimpleNamespace(Content=object, Part=object, GenerateContentConfig=object)
    google.genai = genai
    sys.modules["google.genai"] = genai
    sys.modules["google.genai.types"] = genai.types
    return True
