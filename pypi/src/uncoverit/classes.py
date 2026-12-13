from datetime import datetime, timedelta
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, ConfigDict, Field, model_validator

class _Model(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

class Tag(_Model):
    name: str
    heat: int

class Sample(_Model):
    """The static analysis report"""
    blake3  : str = Field(alias="blake3Hash")
    sha1    : str = Field(alias="sha1Hash")
    sha256  : str = Field(alias="sha256Hash")
    sha512  : str = Field(alias="sha512Hash")
    ssdeep  : str = Field(alias="ssDeep")
    md5     : str = Field(alias="mD5Hash")

    file_name   : str = Field(alias="fileName")
    file_size_b : int = Field(alias="sizeInBytes")

    date     : datetime
    duration : timedelta = Field(alias="staticAnalysisDuration")
    tags     : List[Tag]
    configs  : Optional[Dict[str, Any]] = None
    json_obj : Any = None

class NetworkConnection(_Model):
    ip        : Optional[str] = None
    port      : Optional[int] = None
    host_name : Optional[str] = Field(default=None, alias="hostName")
    country   : Optional[str] = None

class HttpRequest(_Model):
    url         : str
    hostname    : Optional[str] = None
    http_method : str = Field(alias="httpMethod")
    post_body        : Optional[Dict[str, str]] = Field(default=None, alias="postBody") # multipart form fields
    post_body_string : Optional[str] = Field(default=None, alias="postBodyString")

    response_status_code  : Optional[int] = Field(default=None, alias="responseStatusCode")
    response_content_type : Optional[str] = Field(default=None, alias="responseContentType")
    response_size         : Optional[int] = Field(default=None, alias="responseSize")
    response_body_string  : Optional[str] = Field(default=None, alias="responseBodyString") # text answers, cut to 64 KiB
    response_sha256       : Optional[str] = Field(default=None, alias="responseSha256") # any other answer is a file

class FlaggedFile(_Model):
    file_path : str = Field(alias="filePath")
    tags      : List[Tag] = Field(default_factory=list)

class IndicatorEntry(_Model):
    process      : Optional[str] = None # the process fingerprint
    path         : Optional[str] = None
    flagged_item : Optional[str] = Field(default=None, alias="flaggedItem")

class Indicator(_Model):
    description : str
    heat        : int
    entries     : List[IndicatorEntry] = Field(default_factory=list)

class Process(_Model):
    pid           : int
    path          : Optional[str] = None
    parent_pid    : Optional[int] = Field(default=None, alias="parentPid")
    parent_path   : Optional[str] = Field(default=None, alias="parentPath")
    cmd_line_args : Optional[str] = Field(default=None, alias="cmdLineArgs")
    decoded_cmd_line_args : Optional[str] = Field(default=None, alias="decodedCmdLineArgs")
    heat          : int = 1
    timestamp     : int = 0
    children      : List[str] = Field(default_factory=list) # fingerprints of the child processes
    fingerprint        : Optional[str] = Field(default=None, alias="fingerPrint") # pid and spawn time
    parent_fingerprint : Optional[str] = Field(default=None, alias="parentFingerPrint")
    is_sample     : Optional[bool] = Field(default=None, alias="isSample") # the sample's own process, missing in older reports

class VmMessage(_Model):
    message : str
    type    : str

class DynamicReport(_Model):
    """One sandbox run of a sample"""
    sha256       : str = Field(alias="sha256Hash")
    machine_id   : str = Field(alias="machineId")
    overall_heat : int = Field(alias="overallHeat")
    metadata     : Dict[str, Any] = Field(default_factory=dict)
    tags         : List[Tag] = Field(default_factory=list)
    messages     : List[VmMessage] = Field(default_factory=list)
    configs      : Dict[str, Any] = Field(default_factory=dict)
    http_requests : List[HttpRequest] = Field(default_factory=list, alias="httpRequests")
    # keyed by process fingerprint
    outbound_connections_tcp : Dict[str, List[NetworkConnection]] = Field(default_factory=dict, alias="outboundConnectionsTCP")
    outbound_connections_udp : Dict[str, List[NetworkConnection]] = Field(default_factory=dict, alias="outboundConnectionsUDP")
    dns_queries   : List[NetworkConnection] = Field(default_factory=list, alias="dnsQueries")
    flagged_files : List[FlaggedFile] = Field(default_factory=list, alias="flaggedFiles")
    indicators    : Dict[str, List[Indicator]] = Field(default_factory=dict) # keyed by category
    processes     : List[Process] = Field(default_factory=list)

class _Answer(_Model):
    sha256   : str
    status   : str # "DONE", or the job status while there is nothing final to return yet
    json_obj : Any = None

    @property
    def done(self) -> bool:
        return self.status == "DONE"

class _WithStatic(_Answer):
    static : Optional[Sample] = None # only None while the analysis is still running

    @model_validator(mode="after")
    def check_static_when_done(self):
        if self.done and self.static is None:
            raise ValueError("a finished answer has no static report")
        return self

class Report(_WithStatic):
    """
    The report of a sample: its static report and every sandbox run.
    While the analysis is still running only sha256 and status are set.
    """
    dynamic : List[DynamicReport] = Field(default_factory=list) # empty when a config was found statically or the run was cancelled

class StaticResult(_WithStatic):
    """
    The static report of a sample, ready as soon as static analysis is done, while the sandbox run may still be going.
    Until then only sha256 and status are set.
    """

class DynamicResult(_Answer):
    """
    Every sandbox run of a sample, once the whole analysis is over.
    Until then only sha256 and status are set.
    """
    dynamic : List[DynamicReport] = Field(default_factory=list) # empty when a config was found statically or the run was cancelled

class UploadResult(_Model):
    sha256 : str
    # QUEUED: uploaded and queued. ALREADY_ANALYZED: a report exists, fetch it.
    # ALREADY_QUEUED: someone else uploaded the same file and it is being analyzed, wait for it.
    status : str
