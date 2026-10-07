/**
 * Context:
 * win32 console application,
 * linked with Msvcr110.dll,
 * architecture ARM 32bit little endian.
 * Use secure functions when possible, example: _snprintf_s instead of _snprintf
 *
 * A small curl replacement for Windows Phone 8.1: enough of curl's command
 * line to fetch an OAuth token and upload a file to Google Cloud Storage
 * from a shell script (curl -s URL -d DATA, curl --fail -X PUT -H ... -T FILE URL).
 * Same option names, same exit codes, the response body goes to stdout
 * untouched (binary mode), messages go to stderr.
 *
 * Why WinHTTP:
 * - The phone ships C:\Windows\System32\winhttp.dll (WinHTTP 6.3, the
 *   Windows 8.1 one). Its synchronous API maps one to one onto curl's model:
 *   send the request, stream the upload with WinHttpWriteData, read the
 *   status, stream the body. It does HTTP/1.1, chunked encoding and TLS
 *   (Schannel: TLS 1.2, SNI) and checks certificates against the phone's
 *   root store.
 * - The WP8.1 SDK has no winhttp.h nor winhttp.lib: the few declarations
 *   used are in winhttp_api.h and the DLL is loaded at run time.
 *
 * Differences with curl:
 * - HTTP/1.1 only, no progress meter, a single URL per run.
 * - Without -m, WinHTTP's own timeouts apply: 60 s to connect, 30 s without
 *   any data sent or received. With -m, every step is limited to that time
 *   and the total time is checked between blocks of data.
 *
 * Usage: see PrintUsage() or run "wp81Curl.exe --help".
 */

#include <windows.h>
#include <fcntl.h>
#include <io.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "byte_buffer.h"
#include "winhttp_api.h"

// ─── Configuration ────────────────────────────────────────────────────────────
static const char*    PROGRAM_NAME       = "wp81Curl";
static const char*    VERSION            = "1.0";
static const wchar_t* DEFAULT_USER_AGENT = L"wp81Curl/1.0";
static const DWORD    IO_CHUNK_BYTES     = 64 * 1024;
static const int      MAX_HEADERS        = 64;
// ─────────────────────────────────────────────────────────────────────────────

// ─── curl exit codes ─────────────────────────────────────────────────────────
enum ExitCode
{
    CURLE_OK                  = 0,
    CURLE_UNSUPPORTED_PROTOCOL = 1,
    CURLE_FAILED_INIT         = 2,    // also bad command line
    CURLE_URL_MALFORMAT       = 3,
    CURLE_COULDNT_RESOLVE_HOST = 6,
    CURLE_COULDNT_CONNECT     = 7,
    CURLE_WEIRD_SERVER_REPLY  = 8,
    CURLE_HTTP_RETURNED_ERROR = 22,
    CURLE_WRITE_ERROR         = 23,
    CURLE_READ_ERROR          = 26,
    CURLE_OUT_OF_MEMORY       = 27,
    CURLE_OPERATION_TIMEDOUT  = 28,
    CURLE_SSL_CONNECT_ERROR   = 35,
    CURLE_SEND_ERROR          = 55,
    CURLE_RECV_ERROR          = 56,
    CURLE_PEER_FAILED_VERIFICATION = 60,
};

static const int CONTINUE = -1;   // ParseArgs(): no exit code, go on

// ─── Command line ────────────────────────────────────────────────────────────
struct Options
{
    bool           silent;
    bool           showError;
    bool           fail;
    bool           insecure;
    bool           verbose;
    bool           include;
    bool           location;
    bool           hasData;
    ByteBuffer     data;              // -d values joined with '&', UTF-8
    const wchar_t* method;            // -X
    const wchar_t* url;
    const wchar_t* uploadFile;        // -T
    const wchar_t* outputFile;        // -o
    const wchar_t* userAgent;         // -A
    const wchar_t* headers[MAX_HEADERS];
    int            headerCount;
    DWORD          connectTimeoutMs;  // 0: WinHTTP default
    DWORD          maxTimeMs;         // 0: no limit

    Options()
        : silent(false), showError(false), fail(false), insecure(false), verbose(false), include(false),
          location(false), hasData(false), method(nullptr), url(nullptr), uploadFile(nullptr),
          outputFile(nullptr), userAgent(nullptr), headerCount(0), connectTimeoutMs(0), maxTimeMs(0)
    {
    }
};

enum OptionId
{
    OPT_SILENT, OPT_SHOW_ERROR, OPT_FAIL, OPT_INSECURE, OPT_VERBOSE, OPT_INCLUDE, OPT_LOCATION,
    OPT_DATA, OPT_DATA_RAW, OPT_DATA_BINARY, OPT_REQUEST, OPT_HEADER, OPT_UPLOAD_FILE, OPT_OUTPUT,
    OPT_USER_AGENT, OPT_CONNECT_TIMEOUT, OPT_MAX_TIME, OPT_HELP, OPT_VERSION,
};

struct OptionSpec
{
    const wchar_t* longName;
    wchar_t        shortName;   // 0: long form only
    bool           hasArg;
    OptionId       id;
};

static const OptionSpec OPTIONS[] =
{
    { L"silent",          L's', false, OPT_SILENT },
    { L"show-error",      L'S', false, OPT_SHOW_ERROR },
    { L"fail",            L'f', false, OPT_FAIL },
    { L"insecure",        L'k', false, OPT_INSECURE },
    { L"verbose",         L'v', false, OPT_VERBOSE },
    { L"include",         L'i', false, OPT_INCLUDE },
    { L"location",        L'L', false, OPT_LOCATION },
    { L"data",            L'd', true,  OPT_DATA },
    { L"data-ascii",      0,    true,  OPT_DATA },
    { L"data-raw",        0,    true,  OPT_DATA_RAW },
    { L"data-binary",     0,    true,  OPT_DATA_BINARY },
    { L"request",         L'X', true,  OPT_REQUEST },
    { L"header",          L'H', true,  OPT_HEADER },
    { L"upload-file",     L'T', true,  OPT_UPLOAD_FILE },
    { L"output",          L'o', true,  OPT_OUTPUT },
    { L"user-agent",      L'A', true,  OPT_USER_AGENT },
    { L"connect-timeout", 0,    true,  OPT_CONNECT_TIMEOUT },
    { L"max-time",        L'm', true,  OPT_MAX_TIME },
    { L"help",            L'h', false, OPT_HELP },
    { L"version",         L'V', false, OPT_VERSION },
};

static void PrintUsage()
{
    printf("Usage: %s [options...] URL\n", PROGRAM_NAME);
    printf(" -d, --data DATA          POST DATA (application/x-www-form-urlencoded)\n");
    printf("                          @FILE reads FILE (CR/LF removed), @- reads stdin\n");
    printf("     --data-binary DATA   like -d, but @FILE is sent unchanged\n");
    printf("     --data-raw DATA      like -d, without the @FILE meaning\n");
    printf(" -T, --upload-file FILE   PUT the content of FILE (- for stdin)\n");
    printf(" -X, --request METHOD     use METHOD instead of GET / POST / PUT\n");
    printf(" -H, --header \"N: V\"      add or replace a header (\"N:\" removes it)\n");
    printf(" -A, --user-agent TEXT    User-Agent header\n");
    printf(" -o, --output FILE        write the body to FILE instead of stdout\n");
    printf(" -i, --include            write the response headers before the body\n");
    printf(" -f, --fail               exit 22 without output on HTTP errors (>= 400)\n");
    printf(" -s, --silent             no error messages\n");
    printf(" -S, --show-error         error messages even with -s\n");
    printf(" -k, --insecure           do not verify the server certificate\n");
    printf(" -L, --location           follow redirects\n");
    printf(" -v, --verbose            show request and response headers on stderr\n");
    printf("     --connect-timeout S  seconds allowed to connect\n");
    printf(" -m, --max-time S         seconds allowed for the whole transfer\n");
    printf(" -h, --help               this help\n");
    printf(" -V, --version            version\n");
}

// Error messages: "wp81Curl: (CODE) message", hidden by -s unless -S
static int Error(const Options& o, int code, const char* format, ...)
{
    if (!o.silent || o.showError)
    {
        fprintf(stderr, "%s: (%d) ", PROGRAM_NAME, code);
        va_list args;
        va_start(args, format);
        vfprintf(stderr, format, args);
        va_end(args);
        fputc('\n', stderr);
    }
    return code;
}

// Command line errors are always shown, like curl
static int UsageError(const char* format, ...)
{
    fprintf(stderr, "%s: ", PROGRAM_NAME);
    va_list args;
    va_start(args, format);
    vfprintf(stderr, format, args);
    va_end(args);
    fprintf(stderr, "\n%s: try '%s --help' for more information\n", PROGRAM_NAME, PROGRAM_NAME);
    return CURLE_FAILED_INIT;
}

static bool AppendUtf8(ByteBuffer* out, const wchar_t* text)
{
    int needed = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (needed <= 0)
        return false;
    char* utf8 = static_cast<char*>(malloc(needed));
    if (!utf8)
        return false;
    WideCharToMultiByte(CP_UTF8, 0, text, -1, utf8, needed, nullptr, nullptr);
    bool ok = out->Append(utf8, needed - 1);
    free(utf8);
    return ok;
}

// Reads a whole file, or stdin for "-"
static bool ReadAll(const wchar_t* path, ByteBuffer* out)
{
    FILE* f      = nullptr;
    bool  isStdin = wcscmp(path, L"-") == 0;
    if (isStdin)
    {
        _setmode(_fileno(stdin), _O_BINARY);
        f = stdin;
    }
    else if (_wfopen_s(&f, path, L"rb") != 0 || !f)
        return false;

    char chunk[4096];
    bool ok = true;
    size_t read;
    while (ok && (read = fread(chunk, 1, sizeof(chunk), f)) > 0)
        ok = out->Append(chunk, read);
    ok = ok && !ferror(f);

    if (!isStdin)
        fclose(f);
    return ok;
}

// -d / --data-ascii / --data-raw / --data-binary. Several values are joined with '&'.
static int AddData(Options* o, OptionId id, const wchar_t* value)
{
    if (o->hasData && !o->data.Append("&", 1))
        return Error(*o, CURLE_OUT_OF_MEMORY, "Out of memory");
    o->hasData = true;

    if (id == OPT_DATA_RAW || value[0] != L'@')
    {
        if (!AppendUtf8(&o->data, value))
            return Error(*o, CURLE_OUT_OF_MEMORY, "Out of memory");
        return CONTINUE;
    }

    ByteBuffer content;
    if (!ReadAll(value + 1, &content))
        return Error(*o, CURLE_READ_ERROR, "Failed to read data from %ls", value + 1);

    for (size_t i = 0; i < content.size; ++i)
    {
        // curl -d @file drops carriage returns and newlines, --data-binary keeps them
        if (id == OPT_DATA && (content.data[i] == '\r' || content.data[i] == '\n'))
            continue;
        if (!o->data.Append(&content.data[i], 1))
            return Error(*o, CURLE_OUT_OF_MEMORY, "Out of memory");
    }
    return CONTINUE;
}

static bool ParseSeconds(const wchar_t* text, DWORD* milliseconds)
{
    wchar_t* end     = nullptr;
    double   seconds = wcstod(text, &end);
    if (end == text || *end != L'\0' || seconds <= 0 || seconds > 2000000)
        return false;
    *milliseconds = static_cast<DWORD>(seconds * 1000 + 0.5);
    if (*milliseconds == 0)
        *milliseconds = 1;
    return true;
}

static int ApplyOption(Options* o, const OptionSpec& spec, const wchar_t* value)
{
    switch (spec.id)
    {
    case OPT_SILENT:      o->silent    = true; break;
    case OPT_SHOW_ERROR:  o->showError = true; break;
    case OPT_FAIL:        o->fail      = true; break;
    case OPT_INSECURE:    o->insecure  = true; break;
    case OPT_VERBOSE:     o->verbose   = true; break;
    case OPT_INCLUDE:     o->include   = true; break;
    case OPT_LOCATION:    o->location  = true; break;
    case OPT_REQUEST:     o->method     = value; break;
    case OPT_UPLOAD_FILE: o->uploadFile = value; break;
    case OPT_OUTPUT:      o->outputFile = value; break;
    case OPT_USER_AGENT:  o->userAgent  = value; break;

    case OPT_DATA:
    case OPT_DATA_RAW:
    case OPT_DATA_BINARY:
        return AddData(o, spec.id, value);

    case OPT_HEADER:
        if (o->headerCount == MAX_HEADERS)
            return UsageError("too many headers (at most %d)", MAX_HEADERS);
        if (!wcschr(value, L':') && !wcschr(value, L';'))
            return UsageError("header \"%ls\" has no ':'", value);
        o->headers[o->headerCount++] = value;
        break;

    case OPT_CONNECT_TIMEOUT:
        if (!ParseSeconds(value, &o->connectTimeoutMs))
            return UsageError("invalid --connect-timeout value: %ls", value);
        break;

    case OPT_MAX_TIME:
        if (!ParseSeconds(value, &o->maxTimeMs))
            return UsageError("invalid --max-time value: %ls", value);
        break;

    case OPT_HELP:
        PrintUsage();
        return CURLE_OK;

    case OPT_VERSION:
        printf("%s %s (Windows Phone 8.1 ARM, WinHTTP)\n", PROGRAM_NAME, VERSION);
        return CURLE_OK;
    }
    return CONTINUE;
}

static const OptionSpec* FindLong(const wchar_t* name)
{
    for (size_t i = 0; i < _countof(OPTIONS); ++i)
    {
        if (wcscmp(OPTIONS[i].longName, name) == 0)
            return &OPTIONS[i];
    }
    return nullptr;
}

static const OptionSpec* FindShort(wchar_t name)
{
    for (size_t i = 0; i < _countof(OPTIONS); ++i)
    {
        if (OPTIONS[i].shortName == name)
            return &OPTIONS[i];
    }
    return nullptr;
}

// Accepts "--long VALUE", "-x VALUE", "-xVALUE" and grouped flags ("-sSf", "-sXPUT")
static int ParseArgs(int argc, wchar_t* argv[], Options* o)
{
    for (int i = 1; i < argc; ++i)
    {
        const wchar_t* arg = argv[i];
        int            result;

        if (arg[0] == L'-' && arg[1] == L'-' && arg[2] != L'\0')
        {
            const OptionSpec* spec = FindLong(arg + 2);
            if (!spec)
                return UsageError("option %ls: is unknown", arg);
            const wchar_t* value = nullptr;
            if (spec->hasArg)
            {
                if (i + 1 >= argc)
                    return UsageError("option %ls: requires parameter", arg);
                value = argv[++i];
            }
            if ((result = ApplyOption(o, *spec, value)) != CONTINUE)
                return result;
        }
        else if (arg[0] == L'-' && arg[1] != L'\0')
        {
            for (int j = 1; arg[j] != L'\0'; ++j)
            {
                const OptionSpec* spec = FindShort(arg[j]);
                if (!spec)
                    return UsageError("option -%lc: is unknown", arg[j]);
                if (!spec->hasArg)
                {
                    if ((result = ApplyOption(o, *spec, nullptr)) != CONTINUE)
                        return result;
                    continue;
                }

                const wchar_t* value = &arg[j + 1];
                if (*value == L'\0')
                {
                    if (i + 1 >= argc)
                        return UsageError("option -%lc: requires parameter", arg[j]);
                    value = argv[++i];
                }
                if ((result = ApplyOption(o, *spec, value)) != CONTINUE)
                    return result;
                break;   // the rest of this argument was the value
            }
        }
        else
        {
            if (o->url)
                return UsageError("only one URL is supported (got %ls and %ls)", o->url, arg);
            o->url = arg;
        }
    }

    if (!o->url)
        return UsageError("no URL specified");
    if (o->hasData && o->uploadFile)
        return UsageError("-d and -T cannot be used together");
    return CONTINUE;
}

// ─── URL ─────────────────────────────────────────────────────────────────────
struct Target
{
    bool          secure;
    INTERNET_PORT port;
    wchar_t*      host;
    wchar_t*      path;   // path and query, without the #fragment
    wchar_t*      url;    // full URL, after the defaults below

    Target() : secure(false), port(0), host(nullptr), path(nullptr), url(nullptr) {}
    ~Target() { free(host); free(path); free(url); }

private:
    Target(const Target&);
    Target& operator=(const Target&);
};

static wchar_t* DupRange(const wchar_t* text, size_t length)
{
    wchar_t* copy = static_cast<wchar_t*>(malloc((length + 1) * sizeof(wchar_t)));
    if (copy)
    {
        wmemcpy(copy, text, length);
        copy[length] = L'\0';
    }
    return copy;
}

// Like curl: no scheme means http://, and -T FILE with a URL ending in '/' appends the file name
static wchar_t* BuildUrl(const Options& o)
{
    const wchar_t* prefix   = wcsstr(o.url, L"://") ? L"" : L"http://";
    const wchar_t* fileName = L"";
    size_t         urlLength = wcslen(o.url);

    if (o.uploadFile && wcscmp(o.uploadFile, L"-") != 0 && urlLength > 0 && o.url[urlLength - 1] == L'/')
    {
        fileName = o.uploadFile;
        for (const wchar_t* p = o.uploadFile; *p; ++p)
        {
            if (*p == L'\\' || *p == L'/')
                fileName = p + 1;
        }
    }

    size_t   length = wcslen(prefix) + urlLength + wcslen(fileName) + 1;
    wchar_t* url    = static_cast<wchar_t*>(malloc(length * sizeof(wchar_t)));
    if (url)
        swprintf_s(url, length, L"%ls%ls%ls", prefix, o.url, fileName);
    return url;
}

static int ParseTarget(const WinHttpApi& api, const Options& o, Target* t)
{
    t->url = BuildUrl(o);
    if (!t->url)
        return Error(o, CURLE_OUT_OF_MEMORY, "Out of memory");

    URL_COMPONENTS parts = {};
    parts.dwStructSize      = sizeof(parts);
    parts.dwSchemeLength    = static_cast<DWORD>(-1);
    parts.dwHostNameLength  = static_cast<DWORD>(-1);
    parts.dwUserNameLength  = static_cast<DWORD>(-1);
    parts.dwUrlPathLength   = static_cast<DWORD>(-1);
    parts.dwExtraInfoLength = static_cast<DWORD>(-1);
    if (!api.CrackUrl(t->url, 0, 0, &parts))
    {
        if (GetLastError() == ERROR_WINHTTP_UNRECOGNIZED_SCHEME)
            return Error(o, CURLE_UNSUPPORTED_PROTOCOL, "Protocol not supported: %ls", t->url);
        return Error(o, CURLE_URL_MALFORMAT, "URL malformed: %ls", t->url);
    }
    if (parts.nScheme != INTERNET_SCHEME_HTTP && parts.nScheme != INTERNET_SCHEME_HTTPS)
        return Error(o, CURLE_UNSUPPORTED_PROTOCOL, "Protocol not supported: %ls", t->url);
    if (parts.dwHostNameLength == 0)
        return Error(o, CURLE_URL_MALFORMAT, "No host name in URL: %ls", t->url);
    if (parts.dwUserNameLength != 0)
        return Error(o, CURLE_URL_MALFORMAT, "Credentials in the URL are not supported");

    t->secure = parts.nScheme == INTERNET_SCHEME_HTTPS;
    t->port   = parts.nPort;
    t->host   = DupRange(parts.lpszHostName, parts.dwHostNameLength);

    // Path and query follow each other in the URL; the fragment is never sent
    const wchar_t* pathStart  = parts.dwUrlPathLength ? parts.lpszUrlPath : parts.lpszExtraInfo;
    size_t         pathLength = parts.dwUrlPathLength + parts.dwExtraInfoLength;
    if (pathStart)
    {
        const wchar_t* hash = wmemchr(pathStart, L'#', pathLength);
        if (hash)
            pathLength = hash - pathStart;
    }
    if (pathLength == 0)
        t->path = DupRange(L"/", 1);
    else if (pathStart[0] != L'/')
    {
        // "http://host?query": the path is empty, WinHTTP needs "/?query"
        t->path = static_cast<wchar_t*>(malloc((pathLength + 2) * sizeof(wchar_t)));
        if (t->path)
        {
            t->path[0] = L'/';
            wmemcpy(t->path + 1, pathStart, pathLength);
            t->path[pathLength + 1] = L'\0';
        }
    }
    else
        t->path = DupRange(pathStart, pathLength);

    if (!t->host || !t->path)
        return Error(o, CURLE_OUT_OF_MEMORY, "Out of memory");
    return CONTINUE;
}

// ─── WinHTTP errors ──────────────────────────────────────────────────────────
// Detail of a failed TLS handshake, reported by the status callback
static volatile DWORD g_secureFailureFlags = 0;

static void CALLBACK OnStatus(HINTERNET, DWORD_PTR, DWORD status, LPVOID info, DWORD infoLength)
{
    if (status == WINHTTP_CALLBACK_STATUS_SECURE_FAILURE && info && infoLength >= sizeof(DWORD))
        g_secureFailureFlags = *static_cast<DWORD*>(info);
}

static int ReportSecureFailure(const Options& o, DWORD error)
{
    DWORD flags = g_secureFailureFlags;
    switch (error)
    {
    case ERROR_WINHTTP_SECURE_INVALID_CA:        flags |= WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CA;            break;
    case ERROR_WINHTTP_SECURE_CERT_DATE_INVALID: flags |= WINHTTP_CALLBACK_STATUS_FLAG_CERT_DATE_INVALID;     break;
    case ERROR_WINHTTP_SECURE_CERT_CN_INVALID:   flags |= WINHTTP_CALLBACK_STATUS_FLAG_CERT_CN_INVALID;       break;
    case ERROR_WINHTTP_SECURE_INVALID_CERT:      flags |= WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CERT;          break;
    case ERROR_WINHTTP_SECURE_CERT_REV_FAILED:   flags |= WINHTTP_CALLBACK_STATUS_FLAG_CERT_REV_FAILED;       break;
    case ERROR_WINHTTP_SECURE_CERT_REVOKED:      flags |= WINHTTP_CALLBACK_STATUS_FLAG_CERT_REVOKED;          break;
    case ERROR_WINHTTP_SECURE_CHANNEL_ERROR:     flags |= WINHTTP_CALLBACK_STATUS_FLAG_SECURITY_CHANNEL_ERROR; break;
    }

    if (!(flags & ~WINHTTP_CALLBACK_STATUS_FLAG_SECURITY_CHANNEL_ERROR))
        return Error(o, CURLE_SSL_CONNECT_ERROR,
                     "TLS handshake failed (no common protocol or cipher suite?), WinHTTP error %lu", error);

    char reasons[256] = "";
    if (flags & WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CA)
        strcat_s(reasons, " [unknown certificate authority: root missing from the phone store]");
    if (flags & WINHTTP_CALLBACK_STATUS_FLAG_CERT_DATE_INVALID)
        strcat_s(reasons, " [expired or not yet valid: check the phone clock]");
    if (flags & WINHTTP_CALLBACK_STATUS_FLAG_CERT_CN_INVALID)
        strcat_s(reasons, " [name does not match the host]");
    if (flags & WINHTTP_CALLBACK_STATUS_FLAG_CERT_REVOKED)
        strcat_s(reasons, " [revoked]");
    if (flags & WINHTTP_CALLBACK_STATUS_FLAG_CERT_REV_FAILED)
        strcat_s(reasons, " [revocation check failed]");
    if (flags & WINHTTP_CALLBACK_STATUS_FLAG_INVALID_CERT)
        strcat_s(reasons, " [invalid certificate]");
    return Error(o, CURLE_PEER_FAILED_VERIFICATION, "SSL certificate problem:%s (-k skips verification)", reasons);
}

// Maps a WinHTTP error to curl's exit code; defaultCode depends on the step that failed
static int ReportWinHttpError(const Options& o, const Target& t, DWORD error, int defaultCode)
{
    switch (error)
    {
    case ERROR_WINHTTP_NAME_NOT_RESOLVED:
        return Error(o, CURLE_COULDNT_RESOLVE_HOST, "Could not resolve host: %ls", t.host);
    case ERROR_WINHTTP_CANNOT_CONNECT:
        return Error(o, CURLE_COULDNT_CONNECT, "Failed to connect to %ls port %u", t.host, t.port);
    case ERROR_WINHTTP_TIMEOUT:
        return Error(o, CURLE_OPERATION_TIMEDOUT, "Operation timed out");
    case ERROR_WINHTTP_INVALID_SERVER_RESPONSE:
        return Error(o, CURLE_WEIRD_SERVER_REPLY, "Weird server reply");
    case ERROR_WINHTTP_CONNECTION_ERROR:
        return Error(o, defaultCode, "Connection closed or reset");
    case ERROR_WINHTTP_REDIRECT_FAILED:
        return Error(o, defaultCode, "Redirect failed (https to http?)");
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        return Error(o, CURLE_OUT_OF_MEMORY, "Out of memory");
    case ERROR_WINHTTP_SECURE_FAILURE:
    case ERROR_WINHTTP_SECURE_CHANNEL_ERROR:
    case ERROR_WINHTTP_SECURE_INVALID_CA:
    case ERROR_WINHTTP_SECURE_CERT_DATE_INVALID:
    case ERROR_WINHTTP_SECURE_CERT_CN_INVALID:
    case ERROR_WINHTTP_SECURE_INVALID_CERT:
    case ERROR_WINHTTP_SECURE_CERT_REV_FAILED:
    case ERROR_WINHTTP_SECURE_CERT_REVOKED:
        return ReportSecureFailure(o, error);
    default:
        return Error(o, defaultCode, "WinHTTP error %lu", error);
    }
}

// ─── Transfer ────────────────────────────────────────────────────────────────
// Closes a WinHTTP handle when leaving the scope
class InternetHandle
{
public:
    InternetHandle(const WinHttpApi& api, HINTERNET handle) : m_api(api), m_handle(handle) {}
    ~InternetHandle()
    {
        if (m_handle)
            m_api.CloseHandle(m_handle);
    }
    operator HINTERNET() const { return m_handle; }

private:
    const WinHttpApi& m_api;
    HINTERNET         m_handle;

    InternetHandle(const InternetHandle&);
    InternetHandle& operator=(const InternetHandle&);
};

// stdout (binary) or the -o file, opened only once the status is known to be wanted
struct Output
{
    FILE* file;
    bool  owned;

    Output() : file(nullptr), owned(false) {}
    ~Output()
    {
        if (owned && file)
            fclose(file);
    }

    bool Open(const wchar_t* path)
    {
        if (!path || wcscmp(path, L"-") == 0)
        {
            _setmode(_fileno(stdout), _O_BINARY);
            file = stdout;
            return true;
        }
        owned = true;
        return _wfopen_s(&file, path, L"wb") == 0 && file;
    }

    bool Write(const void* data, size_t size)
    {
        return fwrite(data, 1, size, file) == size;
    }
};

static bool IsPastDeadline(const Options& o, ULONGLONG deadline)
{
    return o.maxTimeMs && GetTickCount64() > deadline;
}

// Raw request or response headers (status line included), CRLF separated, UTF-8
static bool QueryRawHeaders(const WinHttpApi& api, HINTERNET request, DWORD infoLevel, ByteBuffer* out)
{
    DWORD size = 0;
    api.QueryHeaders(request, infoLevel, nullptr, nullptr, &size, nullptr);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0)
        return false;

    wchar_t* text = static_cast<wchar_t*>(malloc(size + sizeof(wchar_t)));
    if (!text)
        return false;
    bool ok = api.QueryHeaders(request, infoLevel, nullptr, text, &size, nullptr) != FALSE;
    if (ok)
    {
        text[size / sizeof(wchar_t)] = L'\0';
        ok = AppendUtf8(out, text);
    }
    free(text);
    return ok;
}

// -v: headers on stderr, each line prefixed by "> " or "< "
static void PrintHeaders(const ByteBuffer& headers, const char* prefix)
{
    const char* line = headers.data;
    while (line && *line)
    {
        const char* end  = strstr(line, "\r\n");
        size_t      size = end ? static_cast<size_t>(end - line) : strlen(line);
        if (size > 0)
            fprintf(stderr, "%s%.*s\n", prefix, static_cast<int>(size), line);
        line = end ? end + 2 : line + size;
    }
}

// -v: the phone's WinHTTP answers ERROR_INVALID_PARAMETER to any query of request
// headers, so they are shown like curl does, before sending: the defaults of
// wp81Curl and WinHTTP (Host, User-Agent, Content-Length) merged with the -H ones
static void PrintRequestHeaders(const Options& o, const wchar_t* method, const Target& t, bool hasBody,
                                DWORD bodyLength)
{
    wchar_t hostValue[300];
    if (t.port == (t.secure ? 443 : 80))
        swprintf_s(hostValue, L"%ls", t.host);
    else
        swprintf_s(hostValue, L"%ls:%u", t.host, t.port);
    wchar_t lengthValue[16];
    swprintf_s(lengthValue, L"%lu", bodyLength);

    const int      MAX_LINES = MAX_HEADERS + 5;
    wchar_t        names[MAX_LINES][128];
    const wchar_t* values[MAX_LINES];
    size_t         valueLengths[MAX_LINES];
    int            count = 0;

    // Adds or replaces a header, a null value removes it
    auto set = [&](const wchar_t* name, size_t nameLength, const wchar_t* value, size_t valueLength)
    {
        if (nameLength >= _countof(names[0]))
            return;
        wchar_t key[128];
        wcsncpy_s(key, name, nameLength);
        for (int i = 0; i < count; ++i)
        {
            if (_wcsicmp(names[i], key) != 0)
                continue;
            if (value)
            {
                values[i]       = value;
                valueLengths[i] = valueLength;
                return;
            }
            for (int j = i; j + 1 < count; ++j)
            {
                wcscpy_s(names[j], names[j + 1]);
                values[j]       = values[j + 1];
                valueLengths[j] = valueLengths[j + 1];
            }
            --count;
            return;
        }
        if (value && count < MAX_LINES)
        {
            wcscpy_s(names[count], key);
            values[count]       = value;
            valueLengths[count] = valueLength;
            ++count;
        }
    };

    const wchar_t* userAgent = o.userAgent ? o.userAgent : DEFAULT_USER_AGENT;
    set(L"Host", 4, hostValue, wcslen(hostValue));
    set(L"User-Agent", 10, userAgent, wcslen(userAgent));
    set(L"Accept", 6, L"*/*", 3);
    if (o.hasData)
        set(L"Content-Type", 12, L"application/x-www-form-urlencoded", 33);
    if (hasBody)
        set(L"Content-Length", 14, lengthValue, wcslen(lengthValue));

    for (int i = 0; i < o.headerCount; ++i)
    {
        const wchar_t* header     = o.headers[i];
        size_t         nameLength = wcscspn(header, L":;");
        if (header[nameLength] == L';')
        {
            set(header, nameLength, L"", 0);
            continue;
        }
        const wchar_t* value = header + nameLength + 1;
        while (*value == L' ' || *value == L'\t')
            ++value;
        set(header, nameLength, *value ? value : nullptr, wcslen(value));
    }

    fprintf(stderr, "> %ls %ls HTTP/1.1\n", method, t.path);
    for (int i = 0; i < count; ++i)
        fprintf(stderr, "> %ls: %.*ls\n", names[i], static_cast<int>(valueLengths[i]), values[i]);
}

// Adds -H headers: "Name: value" adds or replaces, "Name:" removes, "Name;" sends an empty value
static bool AddUserHeaders(const WinHttpApi& api, HINTERNET request, const Options& o)
{
    for (int i = 0; i < o.headerCount; ++i)
    {
        const wchar_t* header = o.headers[i];
        const wchar_t* colon  = wcschr(header, L':');
        const wchar_t* semi   = wcschr(header, L';');

        if (!colon || (semi && semi < colon))
        {
            // "Name;" -> "Name:"
            size_t   nameLength = semi - header;
            wchar_t* line       = static_cast<wchar_t*>(malloc((nameLength + 2) * sizeof(wchar_t)));
            if (!line)
                return false;
            wmemcpy(line, header, nameLength);
            line[nameLength]     = L':';
            line[nameLength + 1] = L'\0';
            BOOL ok = api.AddRequestHeaders(request, line, static_cast<DWORD>(-1),
                                            WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
            free(line);
            if (!ok)
                return false;
            continue;
        }

        const wchar_t* value = colon + 1;
        while (*value == L' ' || *value == L'\t')
            ++value;
        if (*value == L'\0')
        {
            // Removing a header that is not there is not an error
            api.AddRequestHeaders(request, header, static_cast<DWORD>(-1), WINHTTP_ADDREQ_FLAG_REPLACE);
            continue;
        }
        if (!api.AddRequestHeaders(request, header, static_cast<DWORD>(-1),
                                   WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE))
            return false;
    }
    return true;
}

// Sends the request with its body: -d data from memory, -T FILE streamed, -T - from memory
static int SendRequestBody(const WinHttpApi& api, HINTERNET request, const Options& o, const Target& t,
                           const wchar_t* method, ULONGLONG deadline)
{
    ByteBuffer stdinBody;
    const char* body     = o.hasData ? o.data.data : nullptr;
    size_t      bodySize = o.hasData ? o.data.size : 0;
    FILE*       file     = nullptr;
    __int64     fileSize = 0;

    if (o.uploadFile && wcscmp(o.uploadFile, L"-") == 0)
    {
        if (!ReadAll(L"-", &stdinBody))
            return Error(o, CURLE_READ_ERROR, "Failed to read the upload data from stdin");
        body     = stdinBody.data;
        bodySize = stdinBody.size;
    }
    else if (o.uploadFile)
    {
        if (_wfopen_s(&file, o.uploadFile, L"rb") != 0 || !file)
            return Error(o, CURLE_READ_ERROR, "Failed to open/read local data from file %ls", o.uploadFile);
        fileSize = _filelengthi64(_fileno(file));
        if (fileSize < 0 || fileSize > 0xFFFFFFFELL)
        {
            fclose(file);
            return Error(o, CURLE_READ_ERROR, "Cannot upload %ls: size unknown or 4 GB or more", o.uploadFile);
        }
    }

    if (bodySize > 0xFFFFFFFEu)
        return Error(o, CURLE_READ_ERROR, "Request body of 4 GB or more");

    DWORD totalLength = file ? static_cast<DWORD>(fileSize) : static_cast<DWORD>(bodySize);
    if (o.verbose)
        PrintRequestHeaders(o, method, t, o.hasData || o.uploadFile, totalLength);

    if (!api.SendRequest(request, nullptr, 0, file ? nullptr : const_cast<char*>(body),
                         file ? 0 : totalLength, totalLength, 0))
    {
        DWORD error = GetLastError();
        if (file)
            fclose(file);
        return ReportWinHttpError(o, t, error, CURLE_SEND_ERROR);
    }
    if (!file)
        return CONTINUE;

    // Stream the file, Content-Length is already announced as totalLength
    int    result    = CONTINUE;
    char*  chunk     = static_cast<char*>(malloc(IO_CHUNK_BYTES));
    DWORD  remaining = totalLength;
    if (!chunk)
        result = Error(o, CURLE_OUT_OF_MEMORY, "Out of memory");

    while (result == CONTINUE && remaining > 0)
    {
        size_t read = fread(chunk, 1, remaining < IO_CHUNK_BYTES ? remaining : IO_CHUNK_BYTES, file);
        if (read == 0)
        {
            result = Error(o, CURLE_READ_ERROR, "Failed to read %ls (file shrank?)", o.uploadFile);
            break;
        }

        DWORD written = 0;
        if (!api.WriteData(request, chunk, static_cast<DWORD>(read), &written) || written != read)
            result = ReportWinHttpError(o, t, GetLastError(), CURLE_SEND_ERROR);
        else if (IsPastDeadline(o, deadline))
            result = Error(o, CURLE_OPERATION_TIMEDOUT, "Operation timed out after %lu milliseconds", o.maxTimeMs);
        remaining -= static_cast<DWORD>(read);
    }

    free(chunk);
    fclose(file);
    return result;
}

static int Perform(const WinHttpApi& api, const Options& o)
{
    ULONGLONG deadline = GetTickCount64() + o.maxTimeMs;

    Target t;
    int    result = ParseTarget(api, o, &t);
    if (result != CONTINUE)
        return result;

    InternetHandle session(api, api.Open(o.userAgent ? o.userAgent : DEFAULT_USER_AGENT,
                                         WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, nullptr, nullptr, 0));
    if (!session)
        return Error(o, CURLE_FAILED_INIT, "WinHttpOpen failed: %lu", GetLastError());

    // Google and most servers require TLS 1.2; SSL 3 is left out on purpose
    DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_1 |
                      WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
    if (!api.SetOption(session, WINHTTP_OPTION_SECURE_PROTOCOLS, &protocols, sizeof(protocols)) && o.verbose)
        fprintf(stderr, "* could not select TLS 1.0-1.2 (error %lu), using the system default\n", GetLastError());

    // WinHTTP defaults: resolve unlimited, connect 60 s, send / receive 30 s without data
    int stepMs    = o.maxTimeMs ? static_cast<int>(o.maxTimeMs) : 30000;
    int connectMs = o.connectTimeoutMs ? static_cast<int>(o.connectTimeoutMs) : (o.maxTimeMs ? stepMs : 60000);
    int resolveMs = o.connectTimeoutMs || o.maxTimeMs ? connectMs : 0;
    api.SetTimeouts(session, resolveMs, connectMs, stepMs, stepMs);

    InternetHandle connection(api, api.Connect(session, t.host, t.port, 0));
    if (!connection)
        return ReportWinHttpError(o, t, GetLastError(), CURLE_COULDNT_CONNECT);

    const wchar_t* method = o.method;
    if (!method)
        method = o.uploadFile ? L"PUT" : (o.hasData ? L"POST" : L"GET");

    // The URL is sent as given, like curl: no escaping by WinHTTP
    DWORD requestFlags = WINHTTP_FLAG_ESCAPE_DISABLE | WINHTTP_FLAG_ESCAPE_DISABLE_QUERY;
    if (t.secure)
        requestFlags |= WINHTTP_FLAG_SECURE;
    InternetHandle request(api, api.OpenRequest(connection, method, t.path, nullptr, nullptr, nullptr,
                                                requestFlags));
    if (!request)
        return ReportWinHttpError(o, t, GetLastError(), CURLE_FAILED_INIT);

    api.SetStatusCallback(request, OnStatus, WINHTTP_CALLBACK_FLAG_SECURE_FAILURE, 0);

    // curl keeps no cookies and only follows redirects with -L
    DWORD features = WINHTTP_DISABLE_COOKIES | (o.location ? 0 : WINHTTP_DISABLE_REDIRECTS);
    api.SetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &features, sizeof(features));

    if (o.insecure && t.secure)
    {
        DWORD security = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE |
                         SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
        if (!api.SetOption(request, WINHTTP_OPTION_SECURITY_FLAGS, &security, sizeof(security)))
            return Error(o, CURLE_FAILED_INIT, "Cannot disable certificate checks: %lu", GetLastError());
    }

    // curl's default headers, then the -H ones which may replace or remove them
    DWORD addFlags = WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE;
    api.AddRequestHeaders(request, L"Accept: */*", static_cast<DWORD>(-1), addFlags);
    if (o.hasData)
        api.AddRequestHeaders(request, L"Content-Type: application/x-www-form-urlencoded",
                              static_cast<DWORD>(-1), addFlags);
    if (!AddUserHeaders(api, request, o))
        return Error(o, CURLE_FAILED_INIT, "Invalid header (WinHTTP error %lu)", GetLastError());

    if (o.verbose)
        fprintf(stderr, "* %ls %ls\n", method, t.url);

    if ((result = SendRequestBody(api, request, o, t, method, deadline)) != CONTINUE)
        return result;

    if (!api.ReceiveResponse(request, nullptr))
        return ReportWinHttpError(o, t, GetLastError(), CURLE_RECV_ERROR);

    DWORD status     = 0;
    DWORD statusSize = sizeof(status);
    if (!api.QueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, nullptr,
                          &status, &statusSize, nullptr))
        return Error(o, CURLE_WEIRD_SERVER_REPLY, "No HTTP status in the response");

    ByteBuffer received;
    bool       haveHeaders = (o.verbose || o.include) &&
                             QueryRawHeaders(api, request, WINHTTP_QUERY_RAW_HEADERS_CRLF, &received);
    if (o.verbose && haveHeaders)
        PrintHeaders(received, "< ");

    if (o.fail && status >= 400)
        return Error(o, CURLE_HTTP_RETURNED_ERROR, "The requested URL returned error: %lu", status);

    Output out;
    if (!out.Open(o.outputFile))
        return Error(o, CURLE_WRITE_ERROR, "Failed to create the file %ls", o.outputFile);
    if (o.include && haveHeaders && !out.Write(received.data, received.size))
        return Error(o, CURLE_WRITE_ERROR, "Failure writing output to destination");

    char* chunk = static_cast<char*>(malloc(IO_CHUNK_BYTES));
    if (!chunk)
        return Error(o, CURLE_OUT_OF_MEMORY, "Out of memory");

    result = CURLE_OK;
    for (;;)
    {
        DWORD read = 0;
        if (!api.ReadData(request, chunk, IO_CHUNK_BYTES, &read))
        {
            result = ReportWinHttpError(o, t, GetLastError(), CURLE_RECV_ERROR);
            break;
        }
        if (read == 0)
            break;
        if (!out.Write(chunk, read))
        {
            result = Error(o, CURLE_WRITE_ERROR, "Failure writing output to destination");
            break;
        }
        if (IsPastDeadline(o, deadline))
        {
            result = Error(o, CURLE_OPERATION_TIMEDOUT, "Operation timed out after %lu milliseconds", o.maxTimeMs);
            break;
        }
    }
    free(chunk);

    if (fflush(out.file) != 0 && result == CURLE_OK)
        result = Error(o, CURLE_WRITE_ERROR, "Failure writing output to destination");
    return result;
}

// ─── Entry point ─────────────────────────────────────────────────────────────
int wmain(int argc, wchar_t* argv[])
{
    Options o;
    int     result = ParseArgs(argc, argv, &o);
    if (result != CONTINUE)
        return result;

    WinHttpApi  api     = {};
    const char* missing = nullptr;
    if (!LoadWinHttp(&api, &missing))
        return Error(o, CURLE_FAILED_INIT, "Cannot load WinHTTP: %s not found (error %lu)", missing, GetLastError());

    return Perform(api, o);
}
