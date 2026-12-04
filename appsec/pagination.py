"""Opaque keyset cursors; authorization remains attached to the query, never the cursor."""
import base64
import json

from .core import InputError
from .milestone2 import instant


def encode(at,identifier):
    return base64.urlsafe_b64encode(json.dumps([at.isoformat(),identifier],separators=(',',':')).encode()).decode().rstrip('=')


def decode(value):
    try:
        if len(value)>1024:raise ValueError()
        at,identifier=json.loads(base64.b64decode(value+'='*((-len(value))%4),altchars=b'-_',validate=True))
        if type(identifier) is not str or len(identifier)>160:raise ValueError()
        return instant(at),identifier
    except (ValueError,TypeError,UnicodeError):raise InputError('cursor: invalid') from None
