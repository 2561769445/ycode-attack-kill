#!/usr/bin/env python3
"""marker_listener.py — 唯一 marker HTTP 回调监听器（SSRF/RCE 归因用）
用法: python3 marker_listener.py [端口] [输出日志文件]
每个命中记录: 时间/来源IP/PATH/UA/全部头。日志排除自测噪声由调用方过滤。"""
import http.server, sys, time, json
port = int(sys.argv[1]) if len(sys.argv) > 1 else 38080
logfile = sys.argv[2] if len(sys.argv) > 2 else f'hits_{port}.log'

class H(http.server.BaseHTTPRequestHandler):
    def _log(self):
        ts = time.strftime('%Y-%m-%d %H:%M:%S')
        ip = self.client_address[0]
        entry = {'ts': ts, 'ip': ip, 'method': self.command,
                 'path': self.path, 'ua': self.headers.get('User-Agent', ''),
                 'headers': {k: v for k, v in self.headers.items()}}
        with open(logfile, 'a', encoding='utf-8') as f:
            f.write(json.dumps(entry, ensure_ascii=False) + '\n')
        print(f'=== HIT {ts} from {ip}:{self.client_address[1]} === {self.command} {self.path} UA={entry["ua"]}', flush=True)
    def do_GET(self):
        self._log()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        body = b'ok'
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_POST = do_PUT = do_HEAD = do_GET
    def log_message(self, *a):
        pass

print(f'[marker_listener] listening on 0.0.0.0:{port} -> {logfile}', flush=True)
http.server.HTTPServer(('0.0.0.0', port), H).serve_forever()
