#!/usr/bin/env python3
"""Save bounded upgrade diagnostics for review from the shared workspace."""
from datetime import datetime, timezone
import os
from pathlib import Path
import re
import tempfile


APP_NAME = 'fluxdown-thunder-bridge'
PROJECT = Path(__file__).resolve().parent.parent
REQUEST_ID = re.compile(r'\breqid=(\d+)\b')
SECRET_FIELD = re.compile(
    r'''(?ix)(?:authorization|pan[-_ ]?auth|(?:api|admin|fluxdown|access)[-_]?token|
    api[-_]?key|token|password|passwd|secret|cookie)\s*["']?\s*[:=]'''
)
JWT = re.compile(r'\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b')
URL_CREDENTIALS = re.compile(r'(https?://)[^\s/@]+:[^\s/@]+@', re.IGNORECASE)


def redact(line):
    if SECRET_FIELD.search(line) or re.search(r'\bBearer\s+\S+', line, re.IGNORECASE):
        return '[已隐藏包含凭据字段的日志行]'
    return JWT.sub('[JWT 已隐藏]', URL_CREDENTIALS.sub(r'\1[凭据已隐藏]@', line))


def read_tail(path, limit, related_only=False):
    try:
        with path.open('rb') as stream:
            stream.seek(0, os.SEEK_END)
            start = max(0, stream.tell() - 8 * 1024 * 1024)
            stream.seek(start)
            data = stream.read()
        if start:
            data = data.partition(b'\n')[2]
        lines = data.decode('utf-8', errors='replace').splitlines()
        if related_only:
            app_lines = [line for line in lines if APP_NAME in line][-80:]
            request_ids = {
                request_id
                for line in app_lines
                for request_id in REQUEST_ID.findall(line)
            }
            lines = [
                line for line in lines
                if APP_NAME in line or request_ids.intersection(REQUEST_ID.findall(line))
            ]
        return [redact(line) for line in lines[-limit:]] or ['[没有匹配的日志]']
    except OSError as error:
        return [f'[无法读取：{error.strerror}]']


def main():
    if os.geteuid() != 0:
        raise SystemExit('请使用 sudo python3 加上本脚本路径运行，以便读取系统日志。')

    sections = [
        ('安装记录', Path('/var/apps') / APP_NAME / 'manifest', 40, False),
        # A single Go error can include well over 80 stack-trace lines. Retain
        # enough preceding context to include the cause before the response error.
        ('应用中心最近错误', Path('/var/log/trim_app_center/error.log'), 2400, False),
        ('应用中心相关记录（包含同一请求的记录）', Path('/var/log/trim_app_center/info.log'), 400, True),
        ('应用生命周期日志', Path('/var/log/apps') / f'{APP_NAME}.log', 40, False),
        ('应用安装日志', Path('/var/apps') / APP_NAME / 'var/install.log', 40, False),
    ]
    generated = datetime.now(timezone.utc).isoformat()
    report = [
        f'FluxDown 迅雷兼容桥升级诊断（UTC：{generated}；收集器 v2）',
        '仅收集安装记录和近期日志；未读取应用令牌或配置文件。',
        '错误日志最多 2400 行；应用中心记录包括应用名及相关请求编号匹配项。',
    ]
    for title, path, limit, related_only in sections:
        report.extend(['', f'=== {title} ===', str(path)])
        report.extend(read_tail(path, limit, related_only))

    output_dir = PROJECT / 'diagnostics'
    if output_dir.is_symlink():
        raise SystemExit('诊断目录不能是符号链接。')
    output_dir.mkdir(mode=0o755, exist_ok=True)
    if not output_dir.is_dir() or output_dir.resolve().parent != PROJECT:
        raise SystemExit('诊断目录位置不符合预期。')
    output_dir.chmod(0o755)
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ-')
    descriptor, filename = tempfile.mkstemp(prefix=f'update-{stamp}', suffix='.txt', dir=output_dir)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
        stream.write('\n'.join(report) + '\n')
        stream.flush()
        # Only the filtered diagnostic copy is shared; source permissions stay intact.
        os.fchmod(stream.fileno(), 0o644)
    print(f'日志已保存：{filename}')
    print('无需复制终端输出。回到对话回复“已保存日志”，即可从共享目录读取。')


if __name__ == '__main__':
    main()
