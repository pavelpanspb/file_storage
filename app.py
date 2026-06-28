import hashlib
import json
import os

from fastapi import FastAPI, Depends, HTTPException, UploadFile, File
from fastapi.responses import FileResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

STORE_DIR = os.environ.get("STORE_DIR", os.path.join(os.path.dirname(__file__), "store"))

USERS = {
    "alice": "pass123",
    "bob": "qwerty",
}

app = FastAPI(title="File Storage")
security = HTTPBasic()
METADATA_PATH = os.path.join(STORE_DIR, ".metadata.json")


def _load_metadata():
    if not os.path.exists(METADATA_PATH):
        return {}
    with open(METADATA_PATH, encoding="utf-8") as f:
        return json.load(f)


def _save_metadata(data):
    os.makedirs(STORE_DIR, exist_ok=True)
    with open(METADATA_PATH, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def _hash_file(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _file_path(filehash: str) -> str:
    return os.path.join(STORE_DIR, filehash[:2], filehash)


def _authenticate(creds: HTTPBasicCredentials = Depends(security)) -> str:
    stored = USERS.get(creds.username)
    if stored is None or stored != creds.password:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return creds.username


@app.post("/upload", status_code=201)
async def upload(
    file: UploadFile = File(...),
    user: str = Depends(_authenticate),
):
    if not file.filename:
        raise HTTPException(status_code=400, detail="Empty filename")

    content = await file.read()
    filehash = _hash_file(content)
    subdir = os.path.join(STORE_DIR, filehash[:2])
    os.makedirs(subdir, exist_ok=True)

    dest = os.path.join(subdir, filehash)
    with open(dest, "wb") as f:
        f.write(content)

    metadata = _load_metadata()
    if filehash not in metadata:
        metadata[filehash] = {"owner": user, "filename": file.filename}
        _save_metadata(metadata)

    return {"hash": filehash}


@app.delete("/delete/{filehash}")
async def delete(
    filehash: str,
    user: str = Depends(_authenticate),
):
    metadata = _load_metadata()
    meta = metadata.get(filehash)
    if meta is None:
        raise HTTPException(status_code=404, detail="File not found")

    if meta["owner"] != user:
        raise HTTPException(status_code=403, detail="Access denied")

    path = _file_path(filehash)
    if os.path.exists(path):
        os.remove(path)

    del metadata[filehash]
    _save_metadata(metadata)

    return {"status": "deleted"}


@app.get("/download/{filehash}")
async def download(filehash: str):
    path = _file_path(filehash)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="File not found")

    metadata = _load_metadata()
    meta = metadata.get(filehash, {})
    filename = meta.get("filename", filehash)

    return FileResponse(path, filename=filename)


@app.on_event("startup")
def startup():
    os.makedirs(STORE_DIR, exist_ok=True)