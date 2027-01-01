# NPM

## Installation
```shell 
npm i uncoverit
```

## Usage

> [!WARNING]
> Please ensure these functions are always ran on the **server-side** to prevent API key abuse.

```js
import { fetchBalance, exists, upload, report, waitForReport, UncoveritAnalysisError } from "uncoverit";

// exported types
import { BalanceResponseType, UploadResponseType, ReportType, FinishedReportType, StaticAnalysisDataType, DynamicAnalysisDataType, JobStatus } from "uncoverit";
```

Every hash is a **SHA-256**. Each analysis is a static analysis and, when no config was found statically, a run in the sandbox (up to about 10 minutes plus its time in the queue).

### Fetching balance
```js
await fetchBalance(apiKey);
```
Example Response:
```json
{
  "requests_left": 300,
  "created_at": "2026-01-26T00:31:39.381Z",
  "expiration_date": "2026-02-26T00:30:39.381Z"
}
```

### Uploading a file
```js
await upload(apiKey, file); // file can be a File, or a Blob with a name. Windows PE (EXE/DLL), Linux ELF and MSI files, up to 100MB
```
Example Response:
```json
{ "sha256": "2c2751b069c34f810f152dd13b6c527d20d1ac6552f2ea702da1c1fb7b0c505b", "status": "QUEUED" }
```
`status` is `QUEUED` (uploaded), `ALREADY_ANALYZED` (a report exists, fetch it) or `ALREADY_QUEUED` (someone else uploaded the same file and it is being analyzed, wait for it). There is no need to check whether a file exists before uploading it.

### Waiting for a report
```js
const { sha256 } = await upload(apiKey, file);
const data = await waitForReport(apiKey, sha256, {
  onStatus: (status, args) => console.log(status, args), // optional, e.g. "QUEUED_DYNAMIC" ["2", "5"] for position 2 of 5
  timeoutMs: 20 * 60 * 1000, // optional, the default
});
```
Follows the analysis on the WebSocket and fetches the report once it is done. It returns `null` for an unknown hash, and throws an `UncoveritAnalysisError` (with its `status`) when the analysis ends without a report: `FAILED`, `INVALID_FILE_UPLOADED` or `UPLOAD_EXPIRED`.

### Fetching a report
```js
await report(apiKey, sha256, { cache: true | false }); // cache defaults to false
```
Returns `null` when the hash is unknown. While the analysis is still running only its status comes back, e.g. `{ "sha256": "…", "status": "RUNNING_DYNAMIC" }`: ask again later, or use `waitForReport`.

> Each `report` call is a billed request, except when it returns `null`. Finished reports don't change, so you can opt into an in-process cache to serve repeat calls for the same hash without billing again (only finished reports are cached):
> ```js
> await report(apiKey, sha256, { cache: true });
> ```
> Caching is off by default to avoid storing data twice if you maintain your own cache. Clear the in-process cache (e.g. to free memory in a long-running process):
> ```js
> import { clearReportCache } from "uncoverit";
> clearReportCache();
> ```

Example Response (shortened):
```json
{
  "sha256": "2c2751b069c34f810f152dd13b6c527d20d1ac6552f2ea702da1c1fb7b0c505b",
  "status": "DONE",
  "static": {
    "date": "2024-08-26T10:00:00Z",
    "blake3Hash": "8347c2669ff2a7d5a1c2e73171bec5c36e3ac5654699c20a622ebf24860255c8",
    "sha512Hash": "8b16496acb3c6671439588287940817892c8920249c4bc967072c537a826afb398d381ff654a196726c0763e129e24c4660dfa39cfc5e42ffa14eacf558af61a",
    "sha256Hash": "2c2751b069c34f810f152dd13b6c527d20d1ac6552f2ea702da1c1fb7b0c505b",
    "sha1Hash": "22dff75a842daeff1919b5fae8bcb2785193873e",
    "mD5Hash": "3e0b4724c6cb604ffef0c10dcff400de",
    "ssDeep": "3072:Xc1GZ7XaS7pNifbi+nIhROuvgGUVrYdVCQ2zrUIx0Exaa2kAHRKdey6rOaxrmKSQ:Xc1G1XJp+bzASHzwIx0tEAHREeKam",
    "fileName": "AccountGrabber.exe",
    "sizeInBytes": 270336,
    "tags": [{ "name": "RAT", "heat": 1 }, { "name": "XWORM", "heat": 10 }],
    "configs": {
      "XWORM": {
        "C2s": "example.com",
        "Ports": "8080",
        "Mutex": "A9lWJ0tQCdsEozbm",
        "Version": "XWorm V5.2"
      }
    },
    "staticAnalysisDuration": "00:00:00.0427370"
  },
  "dynamic": [
    {
      "sha256Hash": "2c2751b069c34f810f152dd13b6c527d20d1ac6552f2ea702da1c1fb7b0c505b",
      "machineId": "3f2b8c1e-0000-0000-0000-000000000000",
      "overallHeat": 10,
      "tags": [{ "name": "XWORM", "heat": 10 }],
      "configs": { "XWORM": { "C2s": "example.com", "Ports": "8080" } },
      "httpRequests": [{ "url": "http://example.com/", "hostname": "example.com", "httpMethod": "GET", "responseStatusCode": 200 }],
      "dnsQueries": [{ "hostName": "example.com" }],
      "outboundConnectionsTCP": { "4120133768000000000": [{ "ip": "93.184.215.14", "port": 8080, "country": "US" }] },
      "outboundConnectionsUDP": {},
      "processes": [{ "pid": 4120, "path": "C:\\Users\\Admin\\Desktop\\AccountGrabber.exe", "heat": 10, "fingerPrint": "4120133768000000000", "isSample": true }],
      "indicators": { "Persistence": [{ "description": "…", "heat": 7, "entries": [] }] },
      "flaggedFiles": [],
      "messages": [],
      "metadata": { "dynamicAnalysisDuration": "00:03:12.5000000" }
    }
  ]
}
```
`dynamic` holds every sandbox run, and is empty when a config was found statically (no sandbox run) or the sandbox run was cancelled. Everything in a report came from malware: treat every string as untrusted.

### Checking if a file exists (`upload` doesn't need this)
```js
await exists(apiKey, file); // file can be a File, Blob or a SHA-256 hash string
```
It's free, and works with a key that has no requests left. `true` means the file was analyzed, is being analyzed, or is being uploaded on the website right now. `false` means it was never uploaded, or its static analysis failed.

Example Response:
```
true
```


# PIP

## Installation
```shell 
pip install uncoverit
```

## Usage

```py
from uncoverit import UncoveritClient
from uncoverit.exceptions import *
```

Every hash is a **SHA-256**. Each analysis is a static analysis and, when no config was found statically, a run in the sandbox (up to about 10 minutes plus its time in the queue).

### Fetching balance
```py
from uncoverit import UncoveritClient
async with await UncoveritClient.create(api_key) as client:
    print(f"Requests left: {client.requests_left}") # set and tracked internally
    print(f"Requests left: {await client.check_balance()}") # makes a http request to fetch the balance
    # prints "Requests left: 1000"
```

### Uploading a file and waiting for its report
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

### Fetching a report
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

### Checking if a file exists (`upload_sample` doesn't need this)
```py
from uncoverit import UncoveritClient
async with await UncoveritClient.create(api_key) as client:
    sha256 = await client.sha256_checksum("malware.exe")
    print(await client.exists(sha256)) # True or False
```
It's free. `True` means the file was analyzed, is being analyzed, or is being uploaded on the website right now. `False` means it was never uploaded, or its static analysis failed.

Everything in a report came from malware: treat every string as untrusted.
