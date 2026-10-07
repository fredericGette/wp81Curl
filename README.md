# wp81Curl

A small `curl` replacement for **Windows Phone 8.1 (ARM32)**, as a Win32
console application. It implements the part of curl's command line that a
shell script needs to get a Google OAuth token and upload a file to Google
Cloud Storage. It uses the same option names and exit codes as curl, so it can
take curl's place in such a script.

```
wp81Curl -s https://oauth2.googleapis.com/token -d "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=$JWT"

wp81Curl --fail -X PUT \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: text/plain; charset=utf-8" \
  -H "Cache-Control: no-cache" \
  --upload-file daily.txt \
  "https://storage.googleapis.com/$BUCKET/public/daily.txt"
```

Both commands have been tested on a phone against Google, and their requests
were checked with an echo server (postman-echo.com).

---

## Usage

```
wp81Curl.exe [options...] URL
```

| Option | Meaning |
|---|---|
| `-d, --data DATA` | POST DATA as `application/x-www-form-urlencoded`. `@FILE` reads FILE without CR/LF, `@-` reads stdin. Several `-d` are joined with `&`. |
| `--data-binary DATA` | like `-d`, but `@FILE` is sent unchanged |
| `--data-raw DATA` | like `-d`, `@` has no special meaning |
| `-T, --upload-file FILE` | PUT the content of FILE (`-` for stdin). A URL ending with `/` gets the file name appended. |
| `-X, --request METHOD` | method instead of GET / POST / PUT |
| `-H, --header "Name: value"` | add or replace a header. `"Name:"` removes it, `"Name;"` sends it with an empty value. |
| `-A, --user-agent TEXT` | User-Agent (default `wp81Curl/1.0`) |
| `-o, --output FILE` | write the body to FILE instead of stdout |
| `-i, --include` | write the response headers before the body |
| `-f, --fail` | on HTTP status >= 400: no output, exit code 22 |
| `-s, --silent` | no error messages |
| `-S, --show-error` | error messages even with `-s` |
| `-k, --insecure` | do not verify the server certificate |
| `-L, --location` | follow redirects |
| `-v, --verbose` | request and response headers on stderr |
| `--connect-timeout S` | seconds allowed to connect |
| `-m, --max-time S` | seconds allowed for the whole transfer |
| `-h, --help`, `-V, --version` | |

Short options can be grouped and can take their value attached: `-sSf`, `-XPUT`.

The response body is written to stdout in binary mode: no CR/LF translation,
nothing added, so it can be piped to `jq`. Messages go to stderr as
`wp81Curl: (CODE) message`.

In a telnet session a JSON body with bare line feeds is shown as a staircase.
This is the console, not the data: pipe it through `jq` or save it with `-o`.

### Examples

```
# Show the request and response headers
wp81Curl -v https://oauth2.googleapis.com/token -d x

# Fail with exit code 22 on an HTTP error
wp81Curl --fail https://oauth2.googleapis.com/token -d x
echo %errorlevel%

# Save the body to a file
wp81Curl -o page.html https://example.com/
```

`-v` prints the `Authorization` header, as curl does: do not share that output
while the token is valid.

---

## Exit codes

Same as curl:

| Code | Meaning |
|---|---|
| 0 | success (also for HTTP errors without `--fail`) |
| 1 | protocol not supported |
| 2 | bad command line, or WinHTTP cannot be loaded |
| 3 | malformed URL |
| 6 | host name not resolved |
| 7 | cannot connect |
| 8 | invalid server response |
| 22 | HTTP status >= 400 with `--fail` |
| 23 | cannot write the output |
| 26 | cannot read the data or upload file |
| 27 | out of memory |
| 28 | timeout |
| 35 | TLS handshake failed (protocol / cipher suite) |
| 55 / 56 | send / receive error |
| 60 | certificate not trusted: the message says why (unknown root, date, name...) |

---

## Differences with curl

- One URL per run, HTTP/1.1 only, no progress meter, no cookies, no proxy option
  (WinHTTP's default proxy configuration applies).
- Without `-m`, WinHTTP's own timeouts apply: 60 s to connect, 30 s without any
  data sent or received. With `-m`, each step is limited to that time and the
  total time is checked between blocks of data.
- `-v` cannot read back the request headers from WinHTTP on the phone (any such
  query fails with `ERROR_INVALID_PARAMETER`). Like curl, it prints them before
  sending: the defaults (`Host`, `User-Agent`, `Accept`, `Content-Type`,
  `Content-Length`) merged with the `-H` ones.
- Uploads are limited to 4 GB.
- Credentials in the URL (`user:password@host`) are not supported.

---

## How HTTPS works on WP8.1

The phone ships `C:\Windows\System32\winhttp.dll`. This is WinHTTP 6.3, the
same version as on desktop Windows 8.1, and it exports the complete WinHTTP
API. The WP8.1 SDK has no `winhttp.h` and no `winhttp.lib`, so:

- the declarations used are in `src/winhttp_api.h`, with the values of the
  desktop Windows 8.1 `winhttp.h`;
- `winhttp.dll` is loaded at run time with `LoadLibraryExW`, which KernelBase
  exports but the phone headers hide. Its address is found through
  `GetProcAddress` on KernelBase.

WinHTTP handles HTTP/1.1 and chunked encoding. TLS is done by Schannel
(TLS 1.2 is requested explicitly, with SNI), and certificates are checked
against the phone's root store. Google's certificates are already trusted by
the phone.

When a certificate is rejected, a status callback gets the detailed reason,
and the error message names it:

- "unknown certificate authority": the server's root is missing from the
  phone's store;
- "expired or not yet valid": usually a wrong phone clock. Check the date and
  time in Settings;
- "name does not match the host".

`-k` skips these checks (diagnosis only).

---

## Building

Requirements (paths are hard-coded in `CMakeLists.txt` and `CMakePresets.json`):

- Windows Phone 8.1 SDK
  (`C:/Program Files (x86)/Windows Phone Kits/8.1`)
- Visual Studio 2012 WP SDK headers and libraries
  (`C:/Program Files (x86)/Microsoft Visual Studio 11.0/VC/WPSDK`)
- LLVM (`clang-cl` and `lld-link` in `C:/Program Files/LLVM/bin`)
- CMake 3.20+ and Ninja

```
cd wp81Curl
cmake --preset arm32-windows
cmake --build build
```

This produces `build/wp81Curl.exe`, an ARM32 console executable linked against
`msvcr110.dll` and Windows API sets present on the phone. `winhttp.dll` is
loaded at run time.

---

## Project layout

```
wp81Curl/
  CMakeLists.txt        build definition (all src/*.cpp and src/*.c)
  CMakePresets.json     arm32-windows preset (clang-cl, lld-link, Ninja)
  src/
    wp81Curl.cpp        entry point, command line, request and response, exit codes
    winhttp_api.h/.cpp  WinHTTP declarations and run-time loading of winhttp.dll
    byte_buffer.h       growable byte buffer (avoids depending on msvcp110.dll)
```

---

## Deployment

Copy `wp81Curl.exe` to the phone, for example in `C:\Data\USERS\Public\Documents`,
and run it from a console session.

- [Install a telnet server on the phone](https://github.com/fredericGette/wp81documentation/tree/main/telnetOverUsb#readme), in order to run the application.
