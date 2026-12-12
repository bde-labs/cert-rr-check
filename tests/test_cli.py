import io
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from cert_rr_check import cli


class CheckTests(unittest.TestCase):
    def cases(self, lines, result=''):
        for line in lines:
            with self.subTest(line=line[:100]):
                self.assertEqual(cli.check_bytes(line.encode()), result)

    def test_clean_with_and_without_prefix(self):
        self.cases(['CERT PKIX 12345 RSASHA256 AA==', 'pkix 12345 8 AA=='])

    def test_clean_case_and_leading_zeros(self):
        self.cases(['cert pkix 1 dsa-nsec3-sha1 AA==', '00001 00000 008 AA=='] +
                   [f'{name} 1 8 AA==' for name in ('URI', 'oid', '253', '254', '8', 'SPKI', 'PGP', 'IPKIX', 'ISPKI', 'IPGP', 'ACPKIX', 'IACPKIX')])

    def test_clean_algorithm_zero_and_names(self):
        self.cases([f'PKIX 65535 {name} AA==' for name in cli.ALGORITHM_NAMES] +
                   [f'1 2 {value} AA==' for value in ('0', '00', '099', '255', '4')] + ['PKIX 1 DeLeTe AA=='])

    def test_clean_base64_splits_and_spare_bits(self):
        self.cases(['PKIX 1 8 ' + value for value in ('AA==', 'AAA=', 'AAAA', 'A A = =', 'AA ==', 'AB==')])

    def test_clean_space_tab_lf_and_no_newline(self):
        self.cases([' \tCERT PKIX\t1 8 AA== \t', ' \tCERT PKIX\t1 8 AA== \t\n'])

    def test_bad_type_reserved_words_and_digits(self):
        self.cases([f'{value} 1 8 AA==' for value in ('0', '00000', '255', '65535', '65536', '065535', 'FOO', 'DELETE')] + ['CERT CERT 1 8 AA==', 'A A A A'], 'error bad-type')

    def test_unknown_and_experimental_info(self):
        self.cases([f'{value} 1 8 AA==' for value in ('9', '00009', '252', '256', '65279')], 'info unknown-type')
        self.cases([f'{value} 1 8 AA==' for value in ('65280', '65534')], 'info experimental')

    def test_later_error_hides_info(self):
        for line, result in [('9 1 256 AA==', 'error bad-algorithm'), ('65280 1 8 A===', 'error bad-cert'), ('65280 1 8 *', 'error bad-shape'), ('9 99999 8 AA==', 'error bad-tag')]:
            self.cases([line], result)

    def test_bad_tag(self):
        self.cases(['PKIX 00000 8 AA==', 'PKIX 65535 8 AA=='])
        self.cases([f'PKIX {tag} 8 AA==' for tag in ('65536', '065535', '+1')], 'error bad-tag')

    def test_bad_algorithm(self):
        self.cases([f'PKIX 1 {alg} AA==' for alg in ('256', '0008', 'DSA-', 'MUSTNOT')], 'error bad-algorithm')

    def test_bad_cert_and_size(self):
        self.cases(['PKIX 1 8 ' + cert for cert in ('A===', '====', 'A', 'AA==AAAA', 'AA== EXTRA', 'AA-==')], 'error bad-cert')
        self.cases(['PKIX 1 8 ' + 'A' * 87372, 'PKIX 1 8 ' + 'A' * 87374 + '=='])
        self.cases(['PKIX 1 8 ' + 'A' * 87376], 'error bad-cert')

    def test_bad_shape_missing(self):
        self.cases(['', '\n', '\r\n', 'CERT', 'PKIX 8 AA==', 'CERT PKIX 1 8', 'PKIX 1 8 AA==\nAAAA\n'], 'error bad-shape')

    def test_bad_shape_allowlist(self):
        self.cases(['\r', '(PKIX 1 8 AA==)', 'PKIX 1 8 AA==)', 'PKIX 1 8 AA==\r\n', 'PKIX\v1 8 AA==', 'PKIX 1 8 AA==.', 'PKIX 1 8 AA==;', '\ufeffPKIX 1 8 AA==', 'PKIX 1 8 AA\ufeff=='], 'error bad-shape')

    def test_too_long_beats_nul(self):
        self.assertEqual(cli.check_bytes(b'\0' + b'A' * 262144), 'error too-long')
        for char in (b'A', b'1'):
            self.assertEqual(cli.check_bytes(char * 262144), 'error bad-shape')

    def test_bad_encoding_nul_and_non_utf8(self):
        for data in (b'\0', b'\xff'):
            self.assertEqual(cli.check_bytes(data), 'error bad-encoding')

    def run_command(self, module, *args, data=None):
        return subprocess.run([sys.executable, '-B', '-m', module, *args], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)

    def test_usage_missing_extra_and_newline(self):
        for args in ((), ('missing\npath', 'other')):
            result = self.run_command('cert_rr_check', *args)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'usage\n'))

    def test_unreadable_missing_directory_and_dash_h(self):
        for path in ('missing\npath', 'missing', '.', '-h'):
            result = self.run_command('cert_rr_check', path)
            self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', b'unreadable\n'))
        for target in ('os.open', 'os.read'):
            out, err = io.StringIO(), io.StringIO()
            with patch.object(sys, 'argv', ['command', '-' if target == 'os.read' else 'missing']), patch(target, side_effect=OSError), redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(cli.main(), 2)
            self.assertEqual((out.getvalue(), err.getvalue()), ('', 'unreadable\n'))
        with patch.object(sys, 'argv', ['command', 'sample']), patch('os.open', return_value=42), patch('os.read', side_effect=[b'PKIX 1 ', b'8 AA==', b'']), patch('os.close', side_effect=OSError), redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(cli.main(), 0)
        self.assertEqual((out.getvalue(), err.getvalue()), ('', ''))

    def test_stdin_dash(self):
        result = self.run_command('cert_rr_check', '-', data=b'PKIX 1 8 AA==\n')
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b'', b''))

    def test_marker_absent_from_output(self):
        result = self.run_command('cert_rr_check', '-', data=b'PKIX 1 8 marker*')
        self.assertEqual((result.returncode, result.stdout, result.stderr), (1, b'error bad-shape\n', b''))

    def test_commands_match_on_samples(self):
        for path in ('samples/clean.txt', 'samples/failing.txt'):
            with open(path, 'rb') as sample:
                expected = cli.check_bytes(sample.read())
            for module in ('cert_rr_check', 'cert_rr_check.cli'):
                result = self.run_command(module, path)
                self.assertEqual((result.returncode, result.stdout, result.stderr),
                                 (1 if expected.startswith('error ') else 0, (expected + '\n').encode() if expected else b'', b''))


if __name__ == '__main__':
    unittest.main()
