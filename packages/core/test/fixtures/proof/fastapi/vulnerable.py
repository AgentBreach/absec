from fastapi import APIRouter, Depends
import httpx
from pydantic import BaseModel

router = APIRouter()


class UserUpdate(BaseModel):
    name: str
    is_admin: bool = False


@router.get("/items/{item_id}")
def read_item(item_id: int, db=Depends(get_db)):
    return db.query(Item).filter(Item.id == item_id).first()


@router.put("/users/{user_id}")
def update_user(user_id: int, payload: UserUpdate, db=Depends(get_db)):
    user = db.get(User, user_id)
    for key, value in payload.dict().items():
        setattr(user, key, value)
    db.commit()
    return user


@router.get("/fetch")
async def fetch_remote(url: str):
    async with httpx.AsyncClient() as client:
        r = await httpx.get(url)
    return r.text


@router.delete("/notes/{note_id}")
def delete_note(note_id: int, db=Depends(get_db)):
    db.query(Note).filter(Note.id == note_id).delete()
    db.commit()
