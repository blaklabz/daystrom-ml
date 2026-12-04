#!/usr/bin/env python3
"""Read-only deployment smoke check; never prints the API bearer token."""
import argparse
import json
import shlex
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url',default='http://172.16.0.196:8765')
    parser.add_argument('--env-file',default='/etc/daystrom/daystrom-api.env')
    args=parser.parse_args()
    token=''
    for line in Path(args.env_file).read_text().splitlines():
        key,separator,value=line.partition('=')
        if separator and key.strip()=='DAYSTROM_API_TOKEN':
            fields=shlex.split(value,comments=True)
            token=fields[0] if fields else ''
    if not token: raise SystemExit('API token not configured; no request sent')
    try:
        with urlopen(Request(args.url.rstrip('/')+'/v1/attention',headers={'Authorization':'Bearer '+token}),timeout=35) as response:
            raw=response.read(1024*1024+1)
        if len(raw)>1024*1024:raise SystemExit('Response too large')
        data=json.loads(raw)
        print(json.dumps({'status':data.get('status'),'partial':data.get('partial'),
            'generated_at':data.get('generated_at'),'request_id':data.get('request_id'),
            'items':len(data.get('items',[])), 'feeds':data.get('feeds',[])},indent=2))
    except HTTPError as error:
        raise SystemExit('Attention endpoint returned HTTP '+str(error.code)) from None
    except (URLError,TimeoutError):
        raise SystemExit('Could not reach Attention endpoint') from None

if __name__=='__main__':main()
