from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from app.database import engine, Base, SessionLocal
from app.routers import api, web
from app.seed import run_seed

Base.metadata.create_all(bind=engine)

db = SessionLocal()
try:
    run_seed(db)
finally:
    db.close()

app = FastAPI(title="Vulnerability Logger")
app.mount("/static", StaticFiles(directory="app/static"), name="static")
app.include_router(api.router)
app.include_router(web.router)
