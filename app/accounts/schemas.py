# Request bodies accepted by the Identity endpoints. Pydantic validates them
# before any handler code runs; invalid input gets a 422 listing the problems
# (see the exception handler in app/main.py).

from typing import Literal

from pydantic import BaseModel, Field, field_validator


# An email address. It is trimmed and lower-cased first, so "Owner@Example.test "
# and "owner@example.test" are the same account.
class Email(BaseModel):
    email: str = Field(
        min_length=3, max_length=254, pattern=r"^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$"
    )

    @field_validator("email", mode="before")
    @classmethod
    def normalize(cls, value):
        return value.strip().lower() if isinstance(value, str) else value


# Register and login. Passwords are 10 to 128 characters; the upper limit keeps
# the scrypt hashing time bounded.
class Credentials(Email):
    password: str = Field(min_length=10, max_length=128)


# A token from an email link (verify, reset or invite).
class Token(BaseModel):
    token: str = Field(min_length=20, max_length=128)


# Reset link plus the new password.
class Reset(Token):
    password: str = Field(min_length=10, max_length=128)


# Shop registration: a name of 2 to 100 characters that is not only spaces.
class Shop(BaseModel):
    name: str = Field(min_length=2, max_length=100, pattern=r"\S")


# The platform admin's decision on a pending shop.
class Decision(BaseModel):
    status: Literal["approved", "rejected"]


# A staff invitation. "owner" is not allowed here: a shop has one owner, the
# person who registered it.
class Invite(Email):
    role: Literal["staff", "finance"]


# Google sign-in. browser_secret is created by the web proxy, never typed by the
# user. link=true adds Google to the signed-in account.
class GoogleStart(BaseModel):
    browser_secret: str = Field(min_length=32, max_length=128)
    link: bool = False


# What Google sends back to the callback: the state from start() and a code.
class GoogleFinish(GoogleStart):
    state: str = Field(min_length=20, max_length=128)
    code: str = Field(min_length=4, max_length=2048)
