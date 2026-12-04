"""Attention queries use a response-size limit in addition to record/time limits."""
import time
import httpx
from daystrom.loki import LokiClient

class AttentionLokiClient(LokiClient):
    def _get(self, endpoint, *, params=None):
        started = time.monotonic()
        body = bytearray()
        with httpx.stream('GET', f'{self.base_url}/loki/api/v1/{endpoint}', params=params, timeout=self.timeout) as response:
            response.raise_for_status()
            for chunk in response.iter_bytes(chunk_size=65536):
                if time.monotonic()-started > self.timeout:
                    raise TimeoutError('Attention query deadline exceeded')
                body.extend(chunk)
                if len(body)>2*1024*1024:
                    raise ValueError('Attention query response too large')
        import json
        result=json.loads(body)
        if not isinstance(result,dict) or result.get('status')!='success':
            raise ValueError('Attention query unsuccessful')
        return result
