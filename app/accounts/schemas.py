from typing import Literal

from pydantic import BaseModel, Field, field_validator


class Email(BaseModel):
    email: str = Field(
        min_length=3, max_length=254, pattern=r"^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$"
    )

    @field_validator("email", mode="before")
    @classmethod
    def normalize(cls, value):
        return value.strip().lower() if isinstance(value, str) else value


class Credentials(Email):
    password: str = Field(min_length=10, max_length=128)


class Token(BaseModel):
    token: str = Field(min_length=20, max_length=128)


class Reset(Token):
    password: str = Field(min_length=10, max_length=128)


class Shop(BaseModel):
    name: str = Field(min_length=2, max_length=100, pattern=r"\S")


class Decision(BaseModel):
    status: Literal["approved", "rejected"]


class Invite(Email):
    role: Literal["staff", "finance"]


class GoogleStart(BaseModel):
    browser_secret: str = Field(min_length=32, max_length=128)
    link: bool = False


class GoogleFinish(GoogleStart):
    state: str = Field(min_length=20, max_length=128)
    code: str = Field(min_length=4, max_length=2048)
