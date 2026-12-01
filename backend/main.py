
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from backend.capture.packet_collector import PacketCollector
from backend.database.db import (
    init_db,
    get_recent_traffic,
    get_recent_anomalies
)


collector = PacketCollector()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield
    collector.stop()


app = FastAPI(
    title="Network Anomaly Detection API",
    description="Local network monitoring API",
    version="1.0.0",
    lifespan=lifespan
)


class CaptureRequest(BaseModel):
    interface: str


@app.get("/")
def root():
    return {
        "project": "Network Anomaly Detection",
        "status": "running"
    }


@app.get("/interfaces")
def interfaces():
    return {
        "interfaces": collector.get_interfaces()
    }


@app.post("/capture/start")
def start_capture(request: CaptureRequest):

    try:
        started = collector.start(request.interface)

        if not started:
            raise HTTPException(
                status_code=409,
                detail="Capture already running"
            )

        return {
            "status": "started",
            "interface": request.interface
        }

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


@app.post("/capture/stop")
def stop_capture():

    collector.stop()

    return {"status": "stopped"}


@app.get("/status")
def status():

    return {
        "running": collector.running,
        "interface": collector.interface,
        "capture_error": collector.capture_error,
        "total_packets": collector.total_packets,
        "total_anomalies": collector.total_anomalies
    }


@app.get("/stats")
def stats():

    return {
        "data": get_recent_traffic(100)
    }


@app.get("/anomalies")
def anomalies():

    return {
        "data": get_recent_anomalies(100)
    }
