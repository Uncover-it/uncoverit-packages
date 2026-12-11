## PIP

### Installation
```shell 
pip install uncoverit
```

### Usage

```py
from uncoverit import UncoveritClient
from uncoverit.exceptions import *
```

Every hash is a **SHA-256**. Each analysis is a static analysis and, when no config was found statically, a run in the sandbox (up to about 10 minutes plus its time in the queue).

Fetching balance:
```py
from uncoverit import UncoveritClient
async with await UncoveritClient.create(api_key) as client:
    print(f"Requests left: {client.requests_left}") # set and tracked internally
    print(f"Requests left: {await client.check_balance()}") # makes a http request to fetch the balance
    # prints "Requests left: 1000"
```

Uploading a file and waiting for its report:
```py
from uncoverit import UncoveritClient
async with await UncoveritClient.create(api_key) as client:
    upload = await client.upload_sample("malware.exe")
    print(upload.sha256)
    print(upload.status) # QUEUED, ALREADY_ANALYZED (a report exists) or ALREADY_QUEUED (someone else uploaded it, wait for it)

    # follows the analysis on the websocket, then fetches the report once
    report = await client.wait_for_report(
        upload.sha256,
        timeout=1200, # seconds, the default
        on_status=lambda status, args: print(status, args), # optional, e.g. QUEUED_DYNAMIC ['2', '5'] for position 2 of 5
    )
    print(report.static.configs)
    print(report.static.tags)
    print(report.static.sha1)
    print(report.static.ssdeep)
    print(report.static.md5)
    for run in report.dynamic: # every sandbox run, empty when a config was found statically
        print(run.overall_heat, run.tags, run.configs)
        print([request.url for request in run.http_requests])
        print([process.path for process in run.processes if process.is_sample])
```
`wait_for_report` returns `None` for an unknown hash, raises `AnalysisFailed` (with its `status`) when the analysis ends without a report (`FAILED`, `INVALID_FILE_UPLOADED`, `UPLOAD_EXPIRED`) and `Timeout` when it does not end in time.

Fetching a report:
```py
from uncoverit import UncoveritClient
async with await UncoveritClient.create(api_key) as client:
    report = await client.fetch_report("e9e6ea632d75dfd3fa741b4d3659ac5e1423533dfa71c64720d48837cf61fd73")
    if report is None:
        print("unknown sample")
    elif not report.done:
        print(report.status) # still running, e.g. RUNNING_DYNAMIC
    else:
        print(report.json_obj.get("static").get("configs")) # print the configs from the json object
        print(report.static.configs) # or get it from the report
        print(report.static.duration) # static analysis duration
        print(report.dynamic) # every sandbox run
```

Everything in a report came from malware: treat every string as untrusted.
