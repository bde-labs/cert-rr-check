import os
import sys

LIMIT = 262144
TYPE_NAMES = ('pkix', 'spki', 'pgp', 'ipkix', 'ispki', 'ipgp', 'acpkix', 'iacpkix', 'uri', 'oid')
ALGORITHM_NAMES = ('delete', 'rsamd5', 'dh', 'dsa', 'rsasha1', 'dsa-nsec3-sha1',
                   'rsasha1-nsec3-sha1', 'rsasha256', 'rsasha512', 'ecc-gost',
                   'ecdsap256sha256', 'ecdsap384sha384', 'ed25519', 'ed448',
                   'sm2sm3', 'mldsa44', 'mtlmldsa44', 'ecc-gost12', 'indirect',
                   'privatedns', 'privateoid')
ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
SHAPE = ALPHABET + '= -\t'


def ascii_fold(text: str) -> str:
    return ''.join(chr(ord(c) + 32) if 'A' <= c <= 'Z' else c for c in text)


def digits(text: str, maximum_length: int) -> bool:
    return 1 <= len(text) <= maximum_length and all('0' <= c <= '9' for c in text)


def check_bytes(data: bytes) -> str:
    if len(data) > LIMIT:
        return 'error too-long'
    if b'\0' in data:
        return 'error bad-encoding'
    try:
        line = data.decode('utf-8')
    except UnicodeDecodeError:
        return 'error bad-encoding'
    if line.endswith('\n'):
        line = line[:-1]
    if any(c not in SHAPE for c in line):
        return 'error bad-shape'
    tokens = line.replace('\t', ' ').split(' ')
    tokens = [token for token in tokens if token]
    if tokens and len(tokens[0]) == 4 and ascii_fold(tokens[0]) == 'cert':
        tokens = tokens[1:]
    if len(tokens) < 4:
        return 'error bad-shape'
    cert_type, tag, algorithm = tokens[:3]
    note = ''
    if digits(cert_type, 5):
        value = int(cert_type)
        if value in (0, 255, 65535) or value > 65535:
            return 'error bad-type'
        if 9 <= value <= 252 or 256 <= value <= 65279:
            note = 'info unknown-type'
        elif 65280 <= value <= 65534:
            note = 'info experimental'
    elif ascii_fold(cert_type) not in TYPE_NAMES:
        return 'error bad-type'
    if not digits(tag, 5) or int(tag) > 65535:
        return 'error bad-tag'
    if digits(algorithm, 3):
        if int(algorithm) > 255:
            return 'error bad-algorithm'
    elif ascii_fold(algorithm) not in ALGORITHM_NAMES:
        return 'error bad-algorithm'
    certificate = ''.join(tokens[3:])
    padding = len(certificate) - len(certificate.rstrip('='))
    content = certificate[:-padding] if padding else certificate
    if (any(c not in ALPHABET for c in content) or
            padding > 2 or len(certificate) % 4 or
            not 1 <= len(certificate) // 4 * 3 - padding <= 65530):
        return 'error bad-cert'
    return note


def main() -> int:
    if len(sys.argv) != 2:
        print('usage', file=sys.stderr)
        return 2
    fd = None
    try:
        fd = 0 if sys.argv[1] == '-' else os.open(sys.argv[1], os.O_RDONLY)
        chunks = []
        remaining = LIMIT + 1
        while remaining:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b''.join(chunks)
    except OSError:
        print('unreadable', file=sys.stderr)
        return 2
    finally:
        if fd is not None and sys.argv[1] != '-':
            try:
                os.close(fd)
            except OSError:
                pass
    result = check_bytes(data)
    if result:
        print(result)
    return 1 if result.startswith('error ') else 0


if __name__ == '__main__':
    sys.exit(main())
