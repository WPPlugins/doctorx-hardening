<?php
/**
 * What the scan looks for in files (the malware check). Each entry:
 *
 * - id:    short name, kept with the issue.
 * - level: critical, high, medium or low.
 * - in:    'php' (PHP files only) or 'any' (every file the scan reads).
 * - re:    a regular expression for preg_match.
 * - what:  what it means, in plain words.
 * - join:  optional. When true, the regular expression reads the file with every joint of two quoted pieces
 *          ('ab' . 'cd') turned into the character \x01, so a name split into pieces can be found.
 *
 * Add more with the filter doctorx_hardening_scan_signatures. The words that give a known shell away are written with
 * one letter in brackets (ev[a]l), so this file never matches itself and no tool takes it for one.
 *
 * @package DoctorX_Hardening
 */

defined( 'ABSPATH' ) || exit;

// A function name split into quoted pieces (bas . e64_decode, each piece in quotes): each letter may be followed by joints (\x01), and
// at least one joint must be there, so the name written whole (as in function_exists) is not taken.
$doctorx_hardening_split = array();
foreach ( array( 'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'create_function', 'assert', 'shell_exec', 'passthru', 'proc_open' ) as $doctorx_hardening_name ) {
	$doctorx_hardening_split[] = implode( '\x01*', str_split( $doctorx_hardening_name ) );
}

return array(
	array(
		'id'    => 'eval-decoded',
		'level' => 'critical',
		'in'    => 'php',
		're'    => '/\b(?:ev[a]l|[a]ssert)\s*\(\s*@?\s*(?:b[a]se64_decode|gz[i]nflate|gzuncompress|gzdecode|str_rot13|strrev|rawurldecode|urldecode|hex2bin|convert_uudecode)\s*\(/i',
		'what'  => __( 'Code runs text it first decodes, the usual shape of a backdoor.', 'doctorx-hardening' ),
	),
	array(
		'id'    => 'run-request',
		'level' => 'critical',
		'in'    => 'php',
		're'    => '/\b(?:ev[a]l|[a]ssert|create_function|system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*@?\s*(?:stripslashes\s*\(\s*|trim\s*\(\s*)?\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\s*\[/i',
		'what'  => __( 'Code runs code or a command sent in the request.', 'doctorx-hardening' ),
	),
	array(
		'id'    => 'call-request',
		'level' => 'critical',
		'in'    => 'php',
		're'    => '/\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(/',
		'what'  => __( 'Code calls a function whose name is sent in the request.', 'doctorx-hardening' ),
	),
	array(
		'id'    => 'preg-e',
		'level' => 'high',
		'in'    => 'php',
		're'    => '/preg_replace\s*\(\s*([\'"])\s*([\/#~@|!%])(?:(?!\1).){0,300}?\2[imsxuADSUXJ]*e[imsxuADSUXJ]*\1\s*,/',
		'what'  => __( 'A preg_replace with the /e modifier runs the replacement as code.', 'doctorx-hardening' ),
	),
	array(
		'id'    => 'decode-chain',
		'level' => 'high',
		'in'    => 'php',
		're'    => '/\b(?:gz[i]nflate|gzuncompress|gzdecode|str_rot13)\s*\(\s*(?:str_rot13\s*\(\s*)?b[a]se64_decode\s*\(/i',
		'what'  => __( 'Code unpacks hidden text (base64 then gzinflate or rot13), a common way to hide a backdoor.', 'doctorx-hardening' ),
	),
	array(
		'id'    => 'split-name',
		'level' => 'high',
		'in'    => 'php',
		'join'  => true,
		're'    => '/[\'"](?=[a-z0-9_]*\x01)(?:' . implode( '|', $doctorx_hardening_split ) . ')[\'"]/i',
		'what'  => __( 'The name of a decoding function is built from pieces, to get past simple scanners.', 'doctorx-hardening' ),
	),
	array(
		'id'    => 'char-codes',
		'level' => 'high',
		'in'    => 'php',
		're'    => '/(?:chr\s*\(\s*\d{1,3}\s*\)\s*\.\s*){12,}/i',
		'what'  => __( 'Text is built from many character codes, a way to hide what code does.', 'doctorx-hardening' ),
	),
	array(
		'id'    => 'include-image',
		'level' => 'high',
		'in'    => 'php',
		're'    => '/\b(?:include|require)(?:_once)?\s*\(?\s*@?\s*[\'"][^\'"\n]{0,200}\.(?:ico|png|jpe?g|gif|bmp|txt|log)[\'"]/i',
		'what'  => __( 'A picture or text file is run as PHP code.', 'doctorx-hardening' ),
	),
	array(
		'id'    => 'shell-name',
		'level' => 'critical',
		'in'    => 'any',
		// Written with case kept: firewall lists name the folders shells make in lower case ("/alfa_data"), and must not match.
		're'    => '/F[i]lesMan|\bWSO\s+[0-9.]+\s*<|WS[O]_VERSION|\br57sh[e]ll|\bc99sh[e]ll|\bb374k\s*(?:sh[e]ll|[0-9])|Ind[o]Xploit|An[o]nymousFox|ALF[A]_D[A]TA|0byt3m[1]n1|<title>[^<]{0,40}M[i]ni\s*Sh[e]ll|\$auth_pass\s*=\s*[\'"][0-9a-f]{32}[\'"]/',
		'what'  => __( 'The file has the name or banner of a known web shell.', 'doctorx-hardening' ),
	),
	array(
		'id'    => 'hex-run',
		'level' => 'high',
		'in'    => 'php',
		're'    => '/(?:\\\\x[0-9a-fA-F]{2}){60,}[^\n]{0,200}(?:ev[a]l|[a]ssert|create_function|\$GLOBALS)|(?:ev[a]l|[a]ssert|create_function)\s*\([^\n]{0,200}(?:\\\\x[0-9a-fA-F]{2}){60,}/',
		'what'  => __( 'Code hidden in a long run of hex escapes is run.', 'doctorx-hardening' ),
	),
	array(
		'id'    => 'long-line',
		'level' => 'high',
		'in'    => 'php',
		're'    => '/^(?=[^\n]{3000,})[^\n]*?\b(?:ev[a]l|[a]ssert|create_function|gz[i]nflate|str_rot13)\s*\(/m',
		'what'  => __( 'A very long line of hidden code that is unpacked and run.', 'doctorx-hardening' ),
	),
	array(
		'id'    => 'globals-calls',
		'level' => 'high',
		'in'    => 'php',
		're'    => '/(?:\$GLOBALS\s*\[\s*[\'"][^\'"]{1,30}[\'"]\s*\]\s*\[\s*\d+\s*\]\s*\.\s*){8,}/',
		'what'  => __( 'Function names are put together from a hidden table, a way to hide what code does.', 'doctorx-hardening' ),
	),
	array(
		'id'    => 'js-eval-codes',
		'level' => 'high',
		'in'    => 'any',
		're'    => '/\bev[a]l\s*\(\s*(?:String\.fromCharCode|unescape|atob)\s*\(/i',
		'what'  => __( 'JavaScript runs code it first decodes.', 'doctorx-hardening' ),
	),
	array(
		'id'    => 'js-write-unescape',
		'level' => 'medium',
		'in'    => 'any',
		're'    => '/document\.write\s*\(\s*unescape\s*\(\s*[\'"]%3C/i',
		'what'  => __( 'JavaScript writes hidden markup into the page.', 'doctorx-hardening' ),
	),
	array(
		'id'    => 'php-handler',
		'level' => 'high',
		'in'    => 'config',
		're'    => '/^\s*(?:AddHandler|SetHandler|AddType|ForceType)\b[^\n]*(?:php|x-httpd)/im',
		'what'  => __( 'A server settings file lets other files run as PHP.', 'doctorx-hardening' ),
	),
);
