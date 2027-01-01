import asyncio
import hashlib
import inspect
import os
import aiohttp
import re
import pefile
import aiofiles
import sys

from .classes import Report, StaticResult, DynamicResult, UploadResult
from .exceptions import InvalidApiKey, InvalidHash, InvalidFile, Timeout, InvalidApiResponse, AnalysisFailed

from typing import Any, Awaitable, Callable, List, Optional, Tuple, Type, TypeVar
from pefile import PEFormatError
from pydantic import ValidationError

ws_endpoint = "wss://api.uncoverit.org/websocket"
key_endpoint = "https://www.uncoverit.org/api"
api_endpoint = "https://api.uncoverit.org/private"

JOB_STATUSES = (
    "RESERVED", "QUEUED_STATIC", "HASHING", "RUNNING_STATIC", "DONE_STATIC_ONLY", "QUEUED_DYNAMIC",
    "RUNNING_DYNAMIC", "DONE_BOTH", "DYNAMIC_ANALYSIS_DOWN", "INVALID_FILE_UPLOADED", "UPLOAD_EXPIRED",
    "SERVER_SHUTTING_DOWN", "FAILED", "CANCELLED",
)
PENDING = ( # what a report answers with while the analysis is still running
    "RESERVED", "QUEUED_STATIC", "HASHING", "RUNNING_STATIC", "QUEUED_DYNAMIC", "RUNNING_DYNAMIC",
    "DYNAMIC_ANALYSIS_DOWN",
)
FINISHED = ("DONE_STATIC_ONLY", "DONE_BOTH", "CANCELLED") # the report can be fetched
# static analysis has saved its report, while the sandbox run may still be going
STATIC_DONE = ("QUEUED_DYNAMIC", "RUNNING_DYNAMIC", "DYNAMIC_ANALYSIS_DOWN") + FINISHED
DEAD_END = ("FAILED", "INVALID_FILE_UPLOADED", "UPLOAD_EXPIRED") # there will never be a report

Answer = TypeVar("Answer", Report, StaticResult, DynamicResult)

# the server pushes every status change except queue positions; asking also keeps
# proxies from closing a socket that is quiet for the whole sandbox run
STATUS_POLL_SECONDS = 10
# a parked job is not in memory, so there is nothing to watch until it is recovered
PARKED_RETRY_SECONDS = 60
BACKOFF_SECONDS = (1, 2, 5, 10, 30)

class UncoveritClient:
    """
    Async API client for uncoverit.org
    """
    def __init__(self, api_key: str, session: Optional[aiohttp.ClientSession] = None):
        self.api_key: str = api_key
        self.requests_left: int = -1
        self.expiration_date: str = ""

        self.sha256_regex = re.compile(r"\b[0-9a-fA-F]{64}\b")

        self._session = session
        self._managed_session = False

    @classmethod
    async def create(cls, api_key: str, session: Optional[aiohttp.ClientSession] = None):
        """
        Asynchronously creates and initializes an Uncoverit client instance.

        This factory method is the preferred way to instantiate the class. It
        establishes the network session and performs an initial API key validation
        to ensure the client is ready for use.

        Args:
            api_key (str): Your Uncoverit API key.
            session (Optional[aiohttp.ClientSession]): An existing aiohttp session
                to reuse. If None, a new session is created automatically. You MUST
                supply the auth headers in this case!

        Returns:
            Uncoverit: An initialized instance of the Uncoverit client.

        Raises:
            InvalidApiKey: If the provided API key is rejected by the server or
                the balance is zero.
            InvalidApiResponse: If the server returns an error during the
                initialization handshake.
        """
        instance = cls(api_key, session)
        auth_header = {"Authorization": api_key}

        if instance._session is None:
            instance._session = aiohttp.ClientSession(headers=auth_header)
            instance._managed_session = True

        try:
            if not await instance.__validate_api_key():
                if instance._managed_session:
                    await instance.close()
                raise InvalidApiKey("Invalid api key or balance 0")
        except Exception:
            if instance._managed_session:
                await instance.close()
            raise

        return instance

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        if self._managed_session:
            await self.close()

    async def __validate_api_key(self) -> bool:
        """INTERNAL DO NOT USE: Validates API key by checking balance"""
        self.requests_left = await self.check_balance(cached=True)
        if self.requests_left <= 0:
            return False
        return True

    def __is_valid_pe(self, filepath: str) -> bool:
        """INTERNAL DO NOT USE: Verifies if the file is a valid PE"""
        try:
            pefile.PE(filepath, fast_load=True).close()
            return True
        except PEFormatError:
            return False

    def __is_valid_elf(self, filepath: str) -> bool:
        """INTERNAL DO NOT USE: Verifies if the file is a valid ELF"""
        with open(filepath, "rb") as file:
            data = file.read(4)
            if len(data) < 4: return False
            return data == b"\x7fELF"

    def __is_valid_msi(self, filepath: str) -> bool:
        """INTERNAL DO NOT USE: Verifies if the file is a valid MSI"""
        with open(filepath,"rb") as file:
            data = file.read(8)
            if len(data) < 8: return False
            return data == b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"

    @staticmethod
    async def _read_json(response: aiohttp.ClientResponse) -> Any:
        """INTERNAL DO NOT USE: The JSON body, or None when there is none"""
        try:
            return await response.json(content_type=None)
        except ValueError:
            return None

    @staticmethod
    def _is_charged(status: int) -> bool:
        """
        INTERNAL DO NOT USE: Whether an upload or report request costs one. A refused key or an empty balance,
        a hash without a report and an error on the server's side don't
        """
        return status < 500 and status not in (401, 403, 404, 429)

    @staticmethod
    async def _call(callback: Optional[Callable], *args) -> None:
        """INTERNAL DO NOT USE: Calls a sync or async callback"""
        if callback is None:
            return
        result = callback(*args)
        if inspect.isawaitable(result):
            await result

    @staticmethod
    def _parse_status(message: str) -> Tuple[Optional[str], List[str]]:
        """INTERNAL DO NOT USE: Splits a STATUS:args message"""
        status, _, rest = message.partition(":")
        if status not in JOB_STATUSES:
            return None, []
        # QUEUED_*:<position>:<total>; RESERVED:<time> has colons of its own
        if status.startswith("QUEUED_"):
            return status, rest.split(":")
        return status, [rest] if rest else []

    @staticmethod
    async def _poll_status(ws: aiohttp.ClientWebSocketResponse) -> None:
        """INTERNAL DO NOT USE: Asks for the status while the socket is open"""
        try:
            while not ws.closed:
                await asyncio.sleep(STATUS_POLL_SECONDS)
                await ws.send_str("STATUS")
        except (ConnectionError, RuntimeError):
            pass # closed under us

    async def _watch(self, sha256: str, stop_at: Tuple[str, ...], on_status: Optional[Callable]) -> Tuple[str, Optional[str]]:
        """
        INTERNAL DO NOT USE: Follows the analysis on the WebSocket until it reaches one of stop_at or a dead end,
        or the socket closes.

        Returns ("final", status) when it got there, ("parked", None) when it waits for a sandbox node
        and is not in memory, ("not_live", None) when the hash is unknown or finished more than 30 seconds
        ago, or ("dropped", None) when the socket closed without a status.
        """
        try:
            ws = await self._session.ws_connect(ws_endpoint, params={"h": sha256})
        except aiohttp.WSServerHandshakeError as e:
            if e.status == 400:
                return "not_live", None
            raise InvalidApiResponse(e.status, {"error": e.message})

        poller = asyncio.ensure_future(self._poll_status(ws))
        try:
            async with ws:
                while True:
                    msg = await ws.receive()
                    if msg.type == aiohttp.WSMsgType.TEXT:
                        message = msg.data
                    elif msg.type == aiohttp.WSMsgType.CLOSE:
                        message = msg.extra or "" # the close reason
                    elif msg.type in (aiohttp.WSMsgType.CLOSING, aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                        return "dropped", None
                    else:
                        continue

                    status, args = self._parse_status(message)
                    if status is not None:
                        await self._call(on_status, status, args)
                    # a final status arrives as the close reason, and also as a text frame first when
                    # the analysis had already ended on connect: returning on the first one acts on it once
                    if status in stop_at or status in DEAD_END:
                        return "final", status
                    if msg.type == aiohttp.WSMsgType.CLOSE:
                        return ("parked", None) if status == "DYNAMIC_ANALYSIS_DOWN" else ("dropped", None)
        finally:
            poller.cancel()

    async def close(self) -> None:
        """Asynchronously cleans up and disposes the client"""
        if self._session and not self._session.closed:
            await self._session.close()
            if sys.platform == 'win32':
                await asyncio.sleep(0.25)

    async def sha256_checksum(self, filepath: str) -> str:
        """
        Asynchronously calculates the sha256 hash for the given file

        Args:
            filepath (str): Filepath

        Returns:
            sha256 (str): Calculated sha256 hash

        Raises:
            FileNotFoundError: If the file does not exist
        """
        if not os.path.exists(filepath):
            raise FileNotFoundError("File does not exist!")

        sha256 = hashlib.sha256()
        async with aiofiles.open(filepath, mode='rb') as f:
            while True:
                block = await f.read(65536)
                if not block:
                    break
                sha256.update(block)
        return sha256.hexdigest()

    async def check_balance(self, cached: bool = False) -> int:
        """
        Checks the balance for the api key that was initalized with the client.

        Returns:
            balance (int): The leftover balance

        Raises:
            InvalidApiResponse: Incase of a non 200 HTTP status code
        """
        if cached and self.requests_left != -1:
            return self.requests_left

        url = f"{key_endpoint}/balance"
        async with self._session.get(url) as response:
            if response.status == 200:
                data = await response.json()
                self.requests_left = data.get("requests_left",0)
                self.expiration_date = data.get("expiration_date","Unknown")
                return self.requests_left
            raise await InvalidApiResponse.from_response(response)

    def validate_hash(self, hash: str) -> bool:
        """
        Validates the given hash

        Args:
            hash (str): The file hash

        Returns:
            True (bool): If the hash is sha256 else False
        """
        return len(hash) == 64 and bool(self.sha256_regex.fullmatch(hash))

    def validate_file(self, filepath: str) -> bool:
        """
        Validates the given file if its usable for analysis

        Args:
            filepath (str): The path to the file

        Returns:
            True (bool): If the file can be uploaded for analysis else False

        Raises:
            FileNotFoundError: If the file does not exist
        """
        if not os.path.exists(filepath):
            raise FileNotFoundError("File does not exist!")

        if self.__is_valid_pe(filepath):
            return True

        if self.__is_valid_elf(filepath):
            return True

        if self.__is_valid_msi(filepath):
            return True

        return False

    async def exists(self, hash: str) -> bool:
        """
        Checks if a file was already uploaded, for free. upload_sample does not need this: it tells you itself
        when a file was already uploaded.

        Args:
            hash (str): The sha256 hash, e.g. from sha256_checksum

        Returns:
            exists (bool): True if the sample was analyzed or is being analyzed, False when it is unknown
                (or its analysis failed)

        Raises:
            InvalidHash: If the hash is not sha256
            InvalidApiResponse: Incase of an error HTTP status code
        """
        if not self.validate_hash(hash):
            raise InvalidHash("Invalid hash! Only SHA256 is supported")

        async with self._session.get(f"{api_endpoint}/sample/{hash.lower()}/exists") as response:
            if response.status != 200:
                raise await InvalidApiResponse.from_response(response)

            data = await self._read_json(response)
            if not isinstance(data, dict) or not isinstance(data.get("exists"), bool):
                raise InvalidApiResponse(response.status, {"raw_body": await response.text()})
            return data["exists"]

    async def upload_sample(self, filepath: str) -> UploadResult:
        """
        Uploads the given file for analysis. Follow the analysis with wait_for_report.
        This functions also tracks the leftover balance locally.

        Args:
            filepath (str): The path to the file to be uploaded

        Returns:
            result (UploadResult): The file's sha256 and its status: QUEUED, ALREADY_ANALYZED
                (fetch the report) or ALREADY_QUEUED (someone else uploaded it, wait for it)

        Raises:
            FileNotFoundError: If the file does not exist
            InvalidFile: If the file is not suitable for upload
            InvalidApiResponse: Incase of an error HTTP status code
        """
        if not os.path.exists(filepath):
            raise FileNotFoundError("File does not exist!")

        if not self.validate_file(filepath):
            raise InvalidFile("Only PE, ELF and MSI files are supported!")

        async with aiofiles.open(filepath, mode="rb") as f:
            data = aiohttp.FormData()
            data.add_field('file', f, filename=os.path.basename(filepath))

            async with self._session.post(f"{api_endpoint}/upload", data=data) as response:
                if self._is_charged(response.status):
                    self.requests_left -= 1
                body = await self._read_json(response)
                sha256 = body.get("sha256") if isinstance(body, dict) else None
                if sha256:
                    if response.status == 200:
                        return UploadResult(sha256=sha256, status="QUEUED")
                    if response.status == 202:
                        return UploadResult(sha256=sha256, status="ALREADY_ANALYZED")
                    if response.status == 400:
                        return UploadResult(sha256=sha256, status="ALREADY_QUEUED")
                raise await InvalidApiResponse.from_response(response)

    async def _fetch(self, hash: str, path: str, model: Type[Answer]) -> Optional[Answer]:
        """INTERNAL DO NOT USE: GETs /sample/{sha256}{path}: the report, or a part of it"""
        if not self.validate_hash(hash):
            raise InvalidHash("Invalid hash! Only SHA256 is supported")

        sha256 = hash.lower()
        async with self._session.get(f"{api_endpoint}/sample/{sha256}{path}") as response:
            if self._is_charged(response.status):
                self.requests_left -= 1
            if response.status == 404:
                return None
            if response.status not in (200, 202):
                raise await InvalidApiResponse.from_response(response)

            data = await self._read_json(response)
            if not isinstance(data, dict):
                raise InvalidApiResponse(response.status, {"raw_body": await response.text()})

            done = response.status == 200
            status = "DONE" if done else data.get("status")
            if not done and status not in PENDING:
                raise InvalidApiResponse(response.status, data)

            try:
                # a model ignores the part it doesn't have, and rejects a finished answer without it
                result = model.model_validate({
                    "sha256": data.get("sha256", sha256),
                    "status": status,
                    "static": data.get("static"),
                    "dynamic": data.get("dynamic") if done else [],
                })
            except ValidationError as e:
                raise InvalidApiResponse(response.status, data) from e
            result.json_obj = data
            if getattr(result, "static", None) is not None:
                result.static.json_obj = data.get("static")
            return result

    async def fetch_report(self, hash: str) -> Optional[Report]:
        """
        Fetches the report for the given sha256 hash: the static report and every sandbox run.
        While the analysis is still running, only its status is returned (report.done is False).
        To get the static report before the sandbox run ends, use fetch_static_report.

        Args:
            hash (str): The sha256 hash

        Returns:
            report (Report): The report, or None when the sample is unknown (or its analysis failed)

        Raises:
            InvalidHash: If the hash is not sha256
            InvalidApiResponse: Incase of an error HTTP status code
        """
        return await self._fetch(hash, "", Report)

    async def fetch_static_report(self, hash: str) -> Optional[StaticResult]:
        """
        Fetches the static report for the given sha256 hash. It is ready as soon as static analysis is done,
        usually within seconds of the upload, while the sandbox run may still be going. Until then only
        the status is returned (result.done is False).

        Args:
            hash (str): The sha256 hash

        Returns:
            result (StaticResult): The static report in result.static, or None when the sample is unknown
                (or its analysis failed)

        Raises:
            InvalidHash: If the hash is not sha256
            InvalidApiResponse: Incase of an error HTTP status code
        """
        return await self._fetch(hash, "/static", StaticResult)

    async def fetch_dynamic_report(self, hash: str) -> Optional[DynamicResult]:
        """
        Fetches every sandbox run for the given sha256 hash, once the whole analysis is over.
        Until then only the status is returned (result.done is False).

        Args:
            hash (str): The sha256 hash

        Returns:
            result (DynamicResult): The sandbox runs in result.dynamic (an empty list when there was none),
                or None when the sample is unknown (or its analysis failed)

        Raises:
            InvalidHash: If the hash is not sha256
            InvalidApiResponse: Incase of an error HTTP status code
        """
        return await self._fetch(hash, "/dynamic", DynamicResult)

    async def _wait(self, hash: str, timeout: float, on_status: Optional[Callable], stop_at: Tuple[str, ...],
                    fetch: Callable[[str], Awaitable[Optional[Answer]]]) -> Optional[Answer]:
        """INTERNAL DO NOT USE: Waits on the WebSocket until the analysis reaches one of stop_at, then fetches once"""
        if not self.validate_hash(hash):
            raise InvalidHash("Invalid hash! Only SHA256 is supported")

        sha256 = hash.lower()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        retries = 0

        def remaining() -> float:
            return deadline - loop.time()

        def backoff() -> float:
            nonlocal retries
            delay = BACKOFF_SECONDS[min(retries, len(BACKOFF_SECONDS) - 1)]
            retries += 1
            return min(delay, max(0.0, remaining()))

        while remaining() > 0:
            try:
                kind, status = await asyncio.wait_for(self._watch(sha256, stop_at, on_status), timeout=remaining())
            except asyncio.TimeoutError:
                break

            if kind == "final" and status in DEAD_END:
                raise AnalysisFailed(status)
            if kind == "parked":
                # no fetch here: a parked job only answers its status
                await asyncio.sleep(min(PARKED_RETRY_SECONDS, max(0.0, remaining())))
                continue
            if kind == "dropped":
                await asyncio.sleep(backoff())
                continue

            # done, or not live: the answer says which. The fetch has to end by the same deadline
            try:
                result = await asyncio.wait_for(fetch(sha256), timeout=max(0.0, remaining()))
            except asyncio.TimeoutError:
                break
            if result is None or result.done:
                return result

            # still running, although the socket was refused
            await asyncio.sleep(backoff())

        raise Timeout("Timed out waiting for the report.")

    async def wait_for_report(self, hash: str, timeout: float = 1200,
                              on_status: Optional[Callable[[str, List[str]], Any]] = None) -> Optional[Report]:
        """
        Waits for the analysis of the given sha256 hash to end, then fetches its report once.
        A sandbox run takes up to about 10 minutes, plus its time in the queue.

        Args:
            hash (str): The sha256 hash, e.g. from upload_sample
            timeout (float): Seconds to wait before giving up, 20 minutes by default
            on_status (Callable): Optional, sync or async. Called with every status the analysis
                reports and its arguments, e.g. ("QUEUED_DYNAMIC", ["2", "5"]) for position 2 of 5

        Returns:
            report (Report): The finished report, or None when the sample is unknown

        Raises:
            InvalidHash: If the hash is not sha256
            AnalysisFailed: If the analysis ended without a report (FAILED, INVALID_FILE_UPLOADED, UPLOAD_EXPIRED)
            Timeout: If the analysis did not end in time
            InvalidApiResponse: Incase of an error HTTP status code
        """
        return await self._wait(hash, timeout, on_status, FINISHED, self.fetch_report)

    async def wait_for_static_report(self, hash: str, timeout: float = 1200,
                                     on_status: Optional[Callable[[str, List[str]], Any]] = None) -> Optional[StaticResult]:
        """
        Waits for static analysis of the given sha256 hash to end, then fetches the static report once.
        Returns as soon as it is ready, usually within seconds, without waiting for the sandbox run:
        get the sandbox runs later with wait_for_dynamic_report.

        Args:
            hash (str): The sha256 hash, e.g. from upload_sample
            timeout (float): Seconds to wait before giving up, 20 minutes by default
            on_status (Callable): Optional, sync or async. Called with every status the analysis reports

        Returns:
            result (StaticResult): The static report in result.static, or None when the sample is unknown

        Raises:
            InvalidHash: If the hash is not sha256
            AnalysisFailed: If the analysis ended without a report (FAILED, INVALID_FILE_UPLOADED, UPLOAD_EXPIRED)
            Timeout: If static analysis did not end in time
            InvalidApiResponse: Incase of an error HTTP status code
        """
        return await self._wait(hash, timeout, on_status, STATIC_DONE, self.fetch_static_report)

    async def wait_for_dynamic_report(self, hash: str, timeout: float = 1200,
                                      on_status: Optional[Callable[[str, List[str]], Any]] = None) -> Optional[DynamicResult]:
        """
        Waits for the analysis of the given sha256 hash to end, then fetches its sandbox runs once.
        Like wait_for_report, but without the static report: use it after wait_for_static_report.

        Args:
            hash (str): The sha256 hash, e.g. from upload_sample
            timeout (float): Seconds to wait before giving up, 20 minutes by default
            on_status (Callable): Optional, sync or async. Called with every status the analysis reports

        Returns:
            result (DynamicResult): The sandbox runs in result.dynamic (an empty list when there was none),
                or None when the sample is unknown

        Raises:
            InvalidHash: If the hash is not sha256
            AnalysisFailed: If the analysis ended without a report (FAILED, INVALID_FILE_UPLOADED, UPLOAD_EXPIRED)
            Timeout: If the analysis did not end in time
            InvalidApiResponse: Incase of an error HTTP status code
        """
        return await self._wait(hash, timeout, on_status, FINISHED, self.fetch_dynamic_report)
