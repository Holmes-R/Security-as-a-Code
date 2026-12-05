"""Private object storage: immutable keys and integrity verification."""
import os
from pathlib import Path

from .compliance import digest


class LocalObjects:
    def __init__(self,root):
        self.root=Path(root).resolve()
        self.root.mkdir(mode=0o700,parents=True,exist_ok=True)

    def put(self,organization,data):
        key=digest(data)
        directory=self.root/organization
        directory.mkdir(mode=0o700,exist_ok=True)
        path=directory/key
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600) if not path.exists() else None
        if fd is not None:
            with os.fdopen(fd,'wb') as file:file.write(data)
        if self.get(organization,key)!=data:raise ValueError('object integrity mismatch')
        return key

    def get(self,organization,key):
        if not all(c in '0123456789abcdef' for c in key) or len(key)!=64 or '/' in organization or '..' in organization:
            raise ValueError('invalid object key')
        data=(self.root/organization/key).read_bytes()
        if digest(data)!=key:raise ValueError('object integrity mismatch')
        return data


class S3Objects:
    """Inject a configured boto3-compatible client; no bucket creation or public ACLs."""
    def __init__(self,client,bucket,prefix='appsec'):
        self.client,self.bucket,self.prefix=client,bucket,prefix

    def put(self,organization,data):
        if not organization or '/' in organization or '..' in organization:raise ValueError('invalid organization')
        key=digest(data)
        self.client.put_object(Bucket=self.bucket,Key=f'{self.prefix}/{organization}/{key}',Body=data,ServerSideEncryption='AES256')
        return key

    def get(self,organization,key):
        if not organization or '/' in organization or '..' in organization:raise ValueError('invalid organization')
        if len(key)!=64 or any(c not in '0123456789abcdef' for c in key):raise ValueError('invalid object key')
        data=self.client.get_object(Bucket=self.bucket,Key=f'{self.prefix}/{organization}/{key}')['Body'].read()
        if digest(data)!=key:raise ValueError('object integrity mismatch')
        return data
