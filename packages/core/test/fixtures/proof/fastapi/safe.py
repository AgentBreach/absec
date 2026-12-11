from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

router = APIRouter()


class NoteIn(BaseModel):
    title: str
    body: str


@router.get("/items/{item_id}")
def read_item(item_id: int, db=Depends(get_db), current_user=Depends(get_current_user)):
    item = db.query(Item).filter(Item.id == item_id, Item.owner_id == current_user.id).first()
    if not item:
        raise HTTPException(status_code=404)
    return item


@router.post("/notes")
def create_note(note: NoteIn, db=Depends(get_db), user=Depends(get_current_user)):
    db.add(Note(**note.dict(), owner_id=user.id))
    db.commit()


@router.post("/webhooks/stripe")
def stripe_webhook(payload: dict):
    return {"ok": True}
