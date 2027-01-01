### Installation
```shell 
npm i uncoverit
```

### Usage

> [!WARNING]
> Please ensure these functions are always ran on the **server-side** to prevent API key abuse.

```js
import {
  fetchBalance, exists, upload,
  report, staticReport, dynamicReport,
  waitForReport, waitForStaticReport, waitForDynamicReport,
  UncoveritAnalysisError,
} from "uncoverit";
```

In TypeScript, the exported types:
```ts
import type {
  BalanceResponseType, UploadResponseType, JobStatus,
  ReportType, FinishedReportType,
  StaticReportType, FinishedStaticReportType, StaticAnalysisDataType,
  DynamicReportType, FinishedDynamicReportType, DynamicAnalysisDataType,
} from "uncoverit";
```

Every hash is a **SHA-256**. Each analysis is a static analysis and, when no config was found statically, a run in the sandbox (up to about 10 minutes plus its time in the queue).

Fetching balance:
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

Uploading a file:
```js
await upload(apiKey, file); // file can be a File, or a Blob with a name. Windows PE (EXE/DLL), Linux ELF and MSI files, up to 100MB
```
Example Response:
```json
{ "sha256": "2c2751b069c34f810f152dd13b6c527d20d1ac6552f2ea702da1c1fb7b0c505b", "status": "QUEUED" }
```
`status` is `QUEUED` (uploaded), `ALREADY_ANALYZED` (a report exists, fetch it) or `ALREADY_QUEUED` (someone else uploaded the same file and it is being analyzed, wait for it). There is no need to check whether a file exists before uploading it.

Waiting for a report:
```js
const { sha256 } = await upload(apiKey, file);
const data = await waitForReport(apiKey, sha256, {
  onStatus: (status, args) => console.log(status, args), // optional, e.g. "QUEUED_DYNAMIC" ["2", "5"] for position 2 of 5
  timeoutMs: 20 * 60 * 1000, // optional, the default
});
```
Follows the analysis on the WebSocket and fetches the report once it is done. It returns `null` for an unknown hash, and throws an `UncoveritAnalysisError` (with its `status`) when the analysis ends without a report: `FAILED`, `INVALID_FILE_UPLOADED` or `UPLOAD_EXPIRED`.

Getting the static report first:
```js
const first = await waitForStaticReport(apiKey, sha256); // usually within seconds
console.log(first?.static.tags, first?.static.configs);

const runs = await waitForDynamicReport(apiKey, sha256); // once the sandbox run is over
console.log(runs?.dynamic);
```
`waitForStaticReport` returns as soon as static analysis is done, without waiting for the sandbox. `waitForDynamicReport` waits for the end, like `waitForReport`, and returns only the sandbox runs. They take the same options and throw the same errors as `waitForReport`. Together they cost two requests, one more than `waitForReport`.

Fetching a report:
```js
await report(apiKey, sha256, { cache: true | false }); // both parts; cache defaults to false
await staticReport(apiKey, sha256); // only the static report: { sha256, status: "DONE", static }
await dynamicReport(apiKey, sha256); // only the sandbox runs: { sha256, status: "DONE", dynamic }
```
Each returns `null` when the hash is unknown. Until there is something final to return, only the status comes back, e.g. `{ "sha256": "…", "status": "RUNNING_DYNAMIC" }`: ask again later, or use the matching `waitFor…` function. `staticReport` is final as soon as static analysis is done, even while the sandbox run is still going. `report` and `dynamicReport` are only final once the whole analysis is over.

> Each `report`, `staticReport` and `dynamicReport` call is a billed request, except when it returns `null`. Finished reports don't change, so you can opt into an in-process cache to serve repeat calls for the same hash without billing again (only finished reports are cached):
> ```js
> await report(apiKey, sha256, { cache: true });
> ```
> Each function has its own cache: a cached `report` doesn't answer `staticReport`. Caching is off by default to avoid storing data twice if you maintain your own cache. Clear the in-process cache (e.g. to free memory in a long-running process):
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

Checking if a file exists (`upload` doesn't need this):
```js
await exists(apiKey, file); // file can be a File, Blob or a SHA-256 hash string
```
It's free, and works with a key that has no requests left. `true` means the file was analyzed, is being analyzed, or is being uploaded on the website right now. `false` means it was never uploaded, or its static analysis failed.

Example Response:
```
true
```
