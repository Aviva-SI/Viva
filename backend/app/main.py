from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .routers import assets, consents, simulations, feeds, mitigations, attack_paths
from .startup import init_db

app = FastAPI(title="Aviva Viva API", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register routers at import time
app.include_router(assets.router)
app.include_router(consents.router)
app.include_router(simulations.router)
app.include_router(feeds.router)
app.include_router(mitigations.router)
app.include_router(attack_paths.router)


@app.get("/api/health")
async def health_check():
    return {"status": "ok"}


@app.on_event("startup")
def on_startup():
    init_db()

