<?php
/*
 * ISKANDER — IPTV Player on Web · same-site proxy for PHP hosting (Hostinger, cPanel and similar)
 *
 * Why it exists: the site is opened over https://, and browsers block every request from an https page to an
 * http:// IPTV server ("mixed content"), so lists, posters and playback fail even though the same file works
 * when opened from the computer. This file relays those requests from the site's own https address.
 * The app finds it by itself and uses it only when it has to.
 *
 * Where to put it: in a folder named "api" next to the app's page, for example
 *     public_html/webapp/index.html
 *     public_html/webapp/api/proxy.php
 *
 * What it will relay, and nothing else:
 *  - GET / HEAD requests made by this site's own pages (Sec-Fetch-Site, or Origin/Referer, must match);
 *  - Xtream Codes paths (player_api.php, get.php, xmltv.php, /live/, /movie/, /series/, /timeshift/, /hls/ …)
 *    and media or image files, on public addresses only (never localhost or private networks);
 *  - optional lock: list your own servers in ALLOWED_HOSTS below to allow only them.
 *
 * Video goes through in pieces of at most 4 MB per request (HLS segments, byte ranges); the browser asks for
 * the next piece itself, so no single request runs for long. Needs PHP 7.4 or newer with the cURL extension.
 */
declare(strict_types=1);

// Optional: only these IPTV servers may be relayed, e.g. 'myserver.com:8080,cdn.myserver.com' (empty = any public server).
const ALLOWED_HOSTS = '';

const CHUNK = 4194304;
const MAX_PLAYLIST = 8388608;
const IPTV_PATH = '~^/(?:player_api\.php|get\.php|xmltv\.php|panel_api\.php|(?:live|movie|series|timeshift|hls|hlsr|streaming|images?)/)~i';
const MEDIA_EXT = '~\.(?:m3u8?|ts|m4s|mp4|m4v|mkv|avi|mov|webm|aac|mp3|key|vtt|srt|jpe?g|png|webp|gif|bmp|svg|ico)$~i';
const XC_SHORT = '~^/[^/]+/[^/]+/\d+$~';                     // http://host/user/pass/123

@ini_set('display_errors', '0');                                  // a PHP notice must never end up inside relayed data
@ini_set('zlib.output_compression', '0');
@set_time_limit(0);
while (ob_get_level() > 0) @ob_end_clean();

function send_json(int $status, array $obj, array $extra = []): void
{
    if (!headers_sent()) {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        header('X-Content-Type-Options: nosniff');
        header('X-LiteSpeed-Cache-Control: no-cache');
        foreach ($extra as $k => $v) header($k . ': ' . $v);
        echo json_encode($obj, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }
    exit;
}

function fail(int $status, string $code, string $message): void
{
    send_json($status, ['error' => $message, 'code' => $code], ['X-Iskander-Proxy' => 'error']);
}

/* links travel as base64url in "b" (a plain http:// link in the address trips the hosting's firewall rules); "u" also works */
function b64url(string $s): string
{
    return rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
}
function un_b64url(string $s): string
{
    $d = base64_decode(strtr($s, '-_', '+/'), true);
    return $d === false ? '' : $d;
}

function from_this_site(): bool
{
    $site = (string)($_SERVER['HTTP_SEC_FETCH_SITE'] ?? '');
    if ($site !== '') return $site === 'same-origin';
    $host = strtolower(trim(explode(',', (string)($_SERVER['HTTP_X_FORWARDED_HOST'] ?? $_SERVER['HTTP_HOST'] ?? ''))[0]));
    $from = (string)($_SERVER['HTTP_ORIGIN'] ?? $_SERVER['HTTP_REFERER'] ?? '');
    if ($from === '' || $host === '') return false;
    $p = parse_url($from);
    if (!is_array($p) || empty($p['host'])) return false;
    return strtolower($p['host']) . (isset($p['port']) ? ':' . $p['port'] : '') === $host;
}

function private_ip(string $ip): bool
{
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        [$a, $b] = array_map('intval', explode('.', $ip));
        return $a === 0 || $a === 10 || $a === 127 || $a >= 224 || ($a === 100 && $b >= 64 && $b <= 127) ||
            ($a === 169 && $b === 254) || ($a === 172 && $b >= 16 && $b <= 31) || ($a === 192 && $b === 168) || ($a === 198 && ($b === 18 || $b === 19));
    }
    $v = strtolower($ip);
    if (strncmp($v, '::ffff:', 7) === 0) {
        $r = substr($v, 7);
        return filter_var($r, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? private_ip($r) : true;
    }
    return $v === '::' || $v === '::1' || preg_match('/^f[cd]/', $v) === 1 || preg_match('/^fe[89ab]/', $v) === 1;
}

/* why a link may not be relayed ('' = it may); $pin receives the checked address, so the connection goes to that one */
function refuse(array $u, ?string &$pin): string
{
    $pin = null;
    $scheme = strtolower((string)($u['scheme'] ?? ''));
    if ($scheme !== 'http' && $scheme !== 'https') return 'Only http and https links are relayed.';
    if (isset($u['user']) || isset($u['pass'])) return 'Links with embedded credentials are not relayed.';
    $host = strtolower(trim((string)($u['host'] ?? ''), '[]'));
    if ($host === '') return 'Missing or invalid link.';
    $allowed = array_values(array_filter(array_map(function ($s) { return strtolower(trim($s)); }, explode(',', ALLOWED_HOSTS))));
    $hostPort = $host . (isset($u['port']) ? ':' . $u['port'] : '');
    if ($allowed && !in_array($hostPort, $allowed, true) && !in_array($host, $allowed, true)) return 'This server is not listed in ALLOWED_HOSTS.';
    $path = (string)($u['path'] ?? '/');
    if (!(preg_match(IPTV_PATH, $path) || preg_match(MEDIA_EXT, $path) || preg_match(XC_SHORT, $path))) return 'Only IPTV and media addresses are relayed.';
    if ($host === 'localhost' || preg_match('/\.(?:localhost|local|internal|home\.arpa)$/', $host)) return 'Local network addresses are not relayed.';
    if (filter_var($host, FILTER_VALIDATE_IP)) {
        $ips = [$host];
    } else {
        $ips = @gethostbynamel($host) ?: [];
        if (!$ips && function_exists('dns_get_record')) {
            foreach (@dns_get_record($host, DNS_AAAA) ?: [] as $rec) if (!empty($rec['ipv6'])) $ips[] = $rec['ipv6'];
        }
        if (!$ips) return '';                                  // unknown host: cURL reports it
    }
    foreach ($ips as $ip) if (private_ip($ip)) return 'Local network addresses are not relayed.';
    if (!filter_var($host, FILTER_VALIDATE_IP)) $pin = $ips[0];
    return '';
}

/* a link relative to another one, as a browser would resolve it */
function resolve_url(string $base, string $rel): string
{
    $rel = preg_replace('/#.*$/s', '', trim($rel));
    if (preg_match('~^[a-z][a-z0-9+.\-]*:~i', $rel)) return $rel;
    $b = parse_url($base);
    $scheme = $b['scheme'] ?? 'http';
    if (strncmp($rel, '//', 2) === 0) return $scheme . ':' . $rel;
    $root = $scheme . '://' . ($b['host'] ?? '') . (isset($b['port']) ? ':' . $b['port'] : '');
    $basePath = $b['path'] ?? '/';
    if ($rel === '') return $base;
    if ($rel[0] === '?') return $root . $basePath . $rel;
    $query = '';
    $qp = strpos($rel, '?');
    if ($qp !== false) { $query = substr($rel, $qp); $rel = substr($rel, 0, $qp); }
    $path = $rel !== '' && $rel[0] === '/' ? $rel : preg_replace('~/[^/]*$~', '/', $basePath) . $rel;
    $out = [];
    foreach (explode('/', $path) as $seg) {
        if ($seg === '..') { if (count($out) > 1) array_pop($out); }
        elseif ($seg !== '.') $out[] = $seg;
    }
    $path = implode('/', $out);
    if ($path === '' || $path[0] !== '/') $path = '/' . $path;
    return $root . $path . $query;
}

/* HLS playlists: every segment, variant and key link is rewritten to come back through this proxy */
function rewrite_hls(string $text, string $base, string $self): string
{
    $wrap = function (string $u) use ($base, $self): string {
        $t = trim($u);
        if (preg_match('/^(?:data|skd):/i', $t)) return $u;
        return $self . '?b=' . b64url(resolve_url($base, $t));
    };
    $lines = preg_split('/\r?\n/', $text);
    foreach ($lines as $i => $line) {
        if (trim($line) === '') continue;
        $lines[$i] = $line[0] === '#'
            ? preg_replace_callback('/URI="([^"]+)"/', function ($m) use ($wrap) { return 'URI="' . $wrap($m[1]) . '"'; }, $line)
            : $wrap($line);
    }
    return implode("\n", $lines);
}

/* the answer's status and headers, as far as they are passed on */
function emit_head(int $status, array $h): void
{
    http_response_code($status ?: 502);
    $type = (string)($h['content-type'] ?? '');
    header('Cache-Control: ' . ($status >= 200 && $status < 300 && stripos($type, 'image/') === 0 ? 'public, max-age=86400' : 'no-store'));
    header("Content-Security-Policy: default-src 'none'; sandbox");
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header('Cross-Origin-Resource-Policy: same-origin');
    header('X-LiteSpeed-Cache-Control: no-cache');
    header('X-Accel-Buffering: no');
    if ($type === '') header_remove('Content-Type');
    foreach (['content-type', 'content-length', 'content-range', 'accept-ranges', 'last-modified', 'etag'] as $k) {
        if (isset($h[$k]) && !($k === 'content-length' && isset($h['content-encoding']))) header(ucwords($k, '-') . ': ' . $h[$k]);
    }
}

/* ---------------------------------------------------------------------------------------------------------- */
if (isset($_GET['ping'])) send_json(200, ['iskander' => 'proxy', 'v' => 1, 'kind' => 'php', 'b64' => true, 'curl' => function_exists('curl_init')]);
$method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));
if ($method !== 'GET' && $method !== 'HEAD') fail(405, 'method', 'Only GET and HEAD requests are relayed.');
if (!function_exists('curl_init')) fail(500, 'curl', 'PHP on this hosting has no cURL: turn on the "curl" extension in the hosting’s PHP settings.');
if (!from_this_site()) fail(403, 'origin', 'Only this site’s own pages can use the proxy.');

$url = isset($_GET['b']) ? un_b64url((string)$_GET['b']) : (string)($_GET['u'] ?? '');
$u = parse_url($url);
if ($url === '' || !is_array($u) || empty($u['host'])) fail(400, 'url', 'Missing or invalid link.');
$self = (string)strtok((string)($_SERVER['REQUEST_URI'] ?? $_SERVER['SCRIPT_NAME'] ?? '/api/proxy.php'), '?');

$headers = ['Accept-Encoding' => 'identity'];
foreach (['Range' => 'HTTP_RANGE', 'If-Range' => 'HTTP_IF_RANGE', 'User-Agent' => 'HTTP_USER_AGENT', 'Accept' => 'HTTP_ACCEPT', 'Accept-Language' => 'HTTP_ACCEPT_LANGUAGE'] as $name => $key) {
    if (!empty($_SERVER[$key])) $headers[$name] = (string)$_SERVER[$key];
}
// a large video file is relayed in pieces: an open-ended byte range is capped and the browser asks for the next one
$path0 = (string)($u['path'] ?? '/');
$big = preg_match('~\.(?:mp4|m4v|mkv|avi|mov|webm)$~i', $path0) || preg_match('~^/(?:movie|series)/~i', $path0);
if ($big && isset($headers['Range']) && preg_match('/^bytes=(\d+)-(\d*)$/', $headers['Range'], $m)) {
    $a = (int)$m[1];
    $b = $m[2] === '' ? PHP_INT_MAX : (int)$m[2];
    if ($b - $a + 1 > CHUNK) $headers['Range'] = 'bytes=' . $a . '-' . ($a + CHUNK - 1);
}

for ($hop = 0; ; $hop++) {
    $pin = null;
    $why = refuse($u, $pin);
    if ($why !== '') fail(403, 'blocked', $why);
    $playlist = preg_match('~\.m3u8$~i', (string)($u['path'] ?? '')) === 1;
    $hh = $headers;
    if ($playlist) unset($hh['Range'], $hh['If-Range']);           // playlists are fetched whole, they are rewritten below
    $port = (int)($u['port'] ?? (strtolower((string)$u['scheme']) === 'https' ? 443 : 80));

    $st = ['status' => 0, 'h' => [], 'mode' => '', 'body' => ''];
    $ch = curl_init($url);
    $opts = [
        CURLOPT_NOBODY => $method === 'HEAD',
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_HTTPHEADER => array_map(function ($k, $v) { return $k . ': ' . $v; }, array_keys($hh), array_values($hh)),
        CURLOPT_CONNECTTIMEOUT => 15,
        CURLOPT_LOW_SPEED_LIMIT => 1,
        CURLOPT_LOW_SPEED_TIME => 25,                         // waiting for the server: give up after 25 s of silence
        CURLOPT_HEADERFUNCTION => function ($ch, string $line) use (&$st): int {
            if (preg_match('~^HTTP/\S+\s+(\d{3})~', $line, $mm)) { $st['status'] = (int)$mm[1]; $st['h'] = []; }
            elseif (strpos($line, ':') !== false) {
                [$k, $v] = explode(':', $line, 2);
                $st['h'][strtolower(trim($k))] = trim($v);
            }
            return strlen($line);
        },
        CURLOPT_WRITEFUNCTION => function ($ch, string $data) use (&$st, $method, $playlist, $u): int {
            if ($st['mode'] === '') {
                $s = $st['status'];
                $type = (string)($st['h']['content-type'] ?? '');
                if ($s >= 300 && $s < 400 && !empty($st['h']['location'])) $st['mode'] = 'skip';
                elseif ($method === 'GET' && $s >= 200 && $s < 300 &&
                    ($playlist || (stripos($type, 'mpegurl') !== false && !preg_match('~/get\.php$~i', (string)($u['path'] ?? ''))))) $st['mode'] = 'buffer';
                else { $st['mode'] = 'stream'; emit_head($s, $st['h']); }
            }
            if ($st['mode'] === 'skip') return strlen($data);
            if ($st['mode'] === 'buffer') {
                $st['body'] .= $data;
                return strlen($st['body']) > MAX_PLAYLIST ? 0 : strlen($data);
            }
            echo $data;
            flush();
            return connection_aborted() ? 0 : strlen($data);   // the viewer went away: stop
        },
    ];
    if ($pin !== null) $opts[CURLOPT_RESOLVE] = [strtolower(trim((string)$u['host'], '[]')) . ':' . $port . ':' . (strpos($pin, ':') !== false ? '[' . $pin . ']' : $pin)];
    curl_setopt_array($ch, $opts);
    curl_exec($ch);
    $errno = curl_errno($ch);
    $err = curl_error($ch);
    unset($ch);

    if ($st['mode'] === 'stream') exit;                            // already passed on (or the viewer left)
    if ($st['mode'] === 'buffer' && strlen($st['body']) > MAX_PLAYLIST) fail(502, 'big', 'The playlist is too large to relay.');
    if ($st['mode'] === 'skip' || ($errno === 0 && $st['status'] >= 300 && $st['status'] < 400 && !empty($st['h']['location']))) {
        if ($hop >= 5) fail(508, 'redirects', 'Too many redirects.');
        $url = resolve_url($url, (string)$st['h']['location']);
        $u = parse_url($url);
        if (!is_array($u) || empty($u['host'])) fail(502, 'url', 'The IPTV server redirected to an invalid link.');
        continue;
    }
    if ($errno !== 0) {
        if ($st['status'] === 0 && in_array($errno, [7, 28], true) && !in_array($port, [80, 443], true)) {
            fail(502, 'port', 'Could not connect to port ' . $port . ' of the IPTV server (' . $err . '). Either the server is down, or this hosting blocks outgoing connections to that port.');
        }
        if ($errno === 28) fail(504, 'timeout', 'The IPTV server did not answer in time.');
        fail(502, 'unreachable', 'Could not reach the IPTV server (' . $err . ').');
    }
    if ($st['mode'] === 'buffer') {
        $text = $st['body'];
        $isHls = stripos($text, '#EXT-X-') !== false;
        $body = $isHls ? rewrite_hls($text, $url, $self) : $text;
        $h = $st['h'];
        unset($h['content-length'], $h['content-range'], $h['accept-ranges'], $h['etag']);
        $h['content-type'] = $isHls ? 'application/vnd.apple.mpegurl' : ((string)($h['content-type'] ?? '') ?: 'text/plain');
        $h['content-length'] = (string)strlen($body);
        emit_head($st['status'] === 206 ? 200 : $st['status'], $h);
        echo $body;
        exit;
    }
    emit_head($st['status'], $st['h']);                            // HEAD, or an answer without a body
    exit;
}
