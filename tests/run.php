<?php

// php tests/run.php

error_reporting(E_ALL);
set_error_handler(function($level, $message, $file, $line)
{
	throw new ErrorException($message, 0, $level, $file, $line);
});
spl_autoload_register(function($class)
{
	require __DIR__ . '/../src/' . str_replace('\\', '/', $class) . '.php';
});

use LowEntryUEPHP\LowEntry;


// made with the Java library
$java = [
	'AES' => '39c01efaaa43fec1bdef238ff3d5f244b4df37e7cdae3e3b66308366c12c8eef7001a9bfd285a269678f4009c7b4b81cfe42d44d42cf1b8fab41314804d41e628b3b70b0bf6bce15e8900e237999d4ab27b93046bd314812b7685c03f05d902fa270db0725ea1a3e6b770b683fc0002b58095f1b0c4f8bd2a801aaf58f2cee1631baa47cae1c27a60a55e6e1f8c7632000e68aad66c35103886d9f32a71c54e1eacb1345caf1138b192b32d6ab57ed18d3a5fc0ccc9fd162855eac55c50479a9d422142962436987234b2efcf4fdb1d44c5f2b34c88abfff40d74622ff411a68ca4b1e0ba5e62d6f851eee2ff731047dbd48ea119b7592b0cbcd9bb9c94326c4b412db0c44c40083ec621a067f15259d0a13f42dfa20b640a37af4ffaa48ed0b8298c7f10e9bee9b7d92cef0a892a20a1d347a1e',
	'AESEMPTY' => '069ffc0bea8c19c6f94f5808cab8bb7d4c5393c2',
	'LZF' => '01800003e80a4c6f7720456e747279204ce0ff09e1ff0de2ff11e3ba1f017920',
	'PUB' => '4050c5935cefbd636bd1d17ece1c2079602ce056dde1f487b33dab4be11a46005d107e2c36d514d330c122d0d8407abc294af5779157e105b69898b5410fe796018968d696c4d3c501f27a50215be3c7db',
	'PRIV' => '4050c5935cefbd636bd1d17ece1c2079602ce056dde1f487b33dab4be11a46005d107e2c36d514d330c122d0d8407abc294af5779157e105b69898b5410fe7960140377bf07fbcfad7b9010e19c7487a9a87847a2d0c196c2723fbf514aacf74445afe33caa40a1c8cb37283f2aa4ce79904301f83e34a6e9447c459230ce529dbff209eb87471916701115fd0afa63178c59b354a9730cb9c15ebcf9b6fb5c25be4ef8246d1587182e67b9fbc95560d9011686ef606629d73fab9898351922485940f',
	'RSA' => '18f3a86cb7d739e371144f78f2079dcd8ca26dd6f1ac53900bd3359389eb84ed8d3b250beb6b044ec06ba6c6bd5d010a1075c813a2f9447feb571028359370d3',
	'SIGN' => '19efdf427ce35071d9760220cfd04244e5d23f571f881fe0cd0d307bc28492667f4cad0641617ceabb894bf2008d318c0f72146f8a544a518f489afe147c2c1d',
];

$tests = 0;
$failed = 0;

function test($name, $code)
{
	global $tests, $failed;
	$tests++;
	try
	{
		$code();
		echo "ok      $name\n";
	}
	catch(Throwable $e)
	{
		$failed++;
		echo "FAILED  $name: " . $e->getMessage() . ' (' . basename($e->getFile()) . ':' . $e->getLine() . ")\n";
	}
	catch(Exception $e) // PHP 5
	{
		$failed++;
		echo "FAILED  $name: " . $e->getMessage() . ' (' . basename($e->getFile()) . ':' . $e->getLine() . ")\n";
	}
}

function same($expected, $actual, $what = '')
{
	if($expected !== $actual)
	{
		throw new Exception(trim($what . ' expected ' . substr(json_encode($expected), 0, 100) . ' but was ' . substr(json_encode($actual), 0, 100)));
	}
}

/** Always the same bytes for the same seed */
function noise($length, $seed)
{
	$bytes = [];
	for($i = 0; count($bytes) < $length; $i++)
	{
		$bytes = array_merge($bytes, array_values(unpack('C*', md5($seed . '-' . $i, true))));
	}
	return array_slice($bytes, 0, $length);
}

$key = LowEntry::stringToBytesUtf8('a key that both sides know');
$data = [];
for($i = 0; $i < 300; $i++)
{
	$data[] = ($i * 7) & 255;
}


// has to be the first one, what was compressed before has an influence on the result
test('lzf gives the same as Java', function() use ($java)
{
	same(strtolower($java['LZF']), strtolower(LowEntry::bytesToHex(LowEntry::compressLzf(LowEntry::stringToBytesUtf8(str_repeat('Low Entry ', 100))))));
});

test('text formats', function()
{
	same('00FFA1', strtoupper(LowEntry::bytesToHex([0, 255, 161])));
	same([0, 255, 161], LowEntry::hexToBytes('00ffa1'));
	same('Zm9vYg==', LowEntry::bytesToBase64(LowEntry::stringToBytesUtf8('foob')));
	same('00000101', LowEntry::bytesToBinary([5]));
	for($size = 0; $size < 40; $size++)
	{
		$bytes = noise($size, $size);
		same($bytes, LowEntry::base64ToBytes(LowEntry::bytesToBase64($bytes)), "base64 $size");
		same($bytes, LowEntry::hexToBytes(LowEntry::bytesToHex($bytes)), "hex $size");
		same($bytes, LowEntry::binaryToBytes(LowEntry::bytesToBinary($bytes)), "binary $size");
	}
});

test('numbers', function()
{
	same([1, 2, 3, 4], LowEntry::integerToBytes(0x01020304));
	same([63, 128, 0, 0], LowEntry::floatToBytes(1.0));
	same([63, 240, 0, 0, 0, 0, 0, 0], LowEntry::doubleToBytes(1.0));
	foreach([0, 1, -1, 127, 128, 255, 256, -2147483648, 2147483647] as $value)
	{
		// negative integers come back as positive ones, existing code relies on it
		same($value & 0xffffffff, LowEntry::bytesToInteger(LowEntry::integerToBytes($value)), 'integer');
	}
	foreach([0, 1, -1, 2147483648, PHP_INT_MAX] as $value)
	{
		same($value, LowEntry::bytesToLong(LowEntry::longToBytes($value)), 'long');
	}
	same(0.1, LowEntry::bytesToDouble(LowEntry::doubleToBytes(0.1)));
	same(true, LowEntry::bytesToBoolean(LowEntry::booleanToBytes(true)));
	same(false, LowEntry::bytesToBoolean(LowEntry::booleanToBytes(false)));
});

test('hash', function()
{
	same('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad', strtolower(LowEntry::bytesToHex(LowEntry::hash('sha256', LowEntry::stringToBytesUtf8('abc')))));
});

test('lzf', function()
{
	foreach([0, 1, 2, 3, 4, 31, 32, 33, 255, 1000, 20000] as $size)
	{
		$repeating = LowEntry::stringToBytesUtf8(substr(str_repeat('Low Entry ', 2000), 0, $size));
		same($repeating, LowEntry::decompressLzf(LowEntry::compressLzf($repeating)), "repeating $size");
		same(noise($size, $size), LowEntry::decompressLzf(LowEntry::compressLzf(noise($size, $size))), "random $size");
	}
});

test('lzf from Java', function() use ($java)
{
	same(str_repeat('Low Entry ', 100), LowEntry::bytesToStringUtf8(LowEntry::decompressLzf(LowEntry::hexToBytes($java['LZF']))));
});

test('aes', function()
{
	foreach([1, 16, 17, 24, 25, 32, 50] as $keyLength)
	{
		foreach([0, 1, 13, 14, 15, 16, 17, 33, 1000] as $size)
		{
			foreach([false, true] as $hash)
			{
				$encrypted = LowEntry::encryptAes(noise($size, 1), noise($keyLength, 2), $hash);
				same(noise($size, 1), LowEntry::decryptAes($encrypted, noise($keyLength, 2), $hash), "key $keyLength, data $size, hash " . (int) $hash);
			}
		}
	}
});

test('aes with a hash refuses a wrong key', function() use ($key, $data)
{
	same([], LowEntry::decryptAes(LowEntry::encryptAes($data, $key, true), noise(16, 3), true));
});

test('aes from Java', function() use ($java, $key, $data)
{
	same($data, LowEntry::decryptAes(LowEntry::hexToBytes($java['AES']), $key, true));
	same([], LowEntry::decryptAes(LowEntry::hexToBytes($java['AESEMPTY']), $key, true));
});

test('rsa', function()
{
	$keys = LowEntry::generateRsaKeys(512);
	$secret = LowEntry::stringToBytesUtf8('secret');
	same($secret, LowEntry::decryptRsa(LowEntry::encryptRsa($secret, $keys->publicKey), $keys->privateKey));
	$hash = LowEntry::hash('md5', $secret);
	$signature = LowEntry::signRsa($hash, $keys->privateKey);
	same(true, LowEntry::verifySignatureRsa($signature, $hash, $keys->publicKey));
	same(false, LowEntry::verifySignatureRsa($signature, LowEntry::hash('md5', $signature), $keys->publicKey));
});

test('rsa from Java', function() use ($java, $data)
{
	$public = LowEntry::bytesToRsaPublicKey(LowEntry::hexToBytes($java['PUB']));
	$private = LowEntry::bytesToRsaPrivateKey(LowEntry::hexToBytes($java['PRIV']));
	same('secret', LowEntry::bytesToStringUtf8(LowEntry::decryptRsa(LowEntry::hexToBytes($java['RSA']), $private)));
	same(true, LowEntry::verifySignatureRsa(LowEntry::hexToBytes($java['SIGN']), LowEntry::hash('md5', $data), $public));
	$public2 = LowEntry::bytesToRsaPublicKey(LowEntry::rsaPublicKeyToBytes($public));
	$private2 = LowEntry::bytesToRsaPrivateKey(LowEntry::rsaPrivateKeyToBytes($private));
	same('secret', LowEntry::bytesToStringUtf8(LowEntry::decryptRsa(LowEntry::encryptRsa(LowEntry::stringToBytesUtf8('secret'), $public2), $private2)));
});

// always gives the same data, in every language
function sample($size, $kinds, $repeat)
{
	$bytes = [];
	$state = $size + $kinds + $repeat;
	for($i = 0; $i < $size; $i++)
	{
		$state = (($state * 1103515245) + 12345) & 0x7fffffff;
		$random = $state >> 16;
		if(($repeat > 0) && ($i >= 64) && (($random % $repeat) == 0))
		{
			$distance = 1 + (($state >> 8) % min($i, 40000));
			for($n = 3 + ($random % 30); ($n > 0) && ($i < $size); $n--)
			{
				$bytes[$i] = $bytes[$i - $distance];
				$i++;
			}
			$i--;
		}
		else
		{
			$bytes[$i] = (($random % $kinds) * ($random % 7)) & 255;
		}
	}
	return $bytes;
}

function text($bytes)
{
	return implode('', array_map('chr', $bytes));
}

function hexOf($bytes)
{
	return strtolower(LowEntry::bytesToHex($bytes));
}

// the first bit goes into the lowest bit, spaces are ignored
function bits($bits)
{
	$bits = str_replace(' ', '', $bits);
	$bytes = array_fill(0, (int) ceil(strlen($bits) / 8), 0);
	for($i = 0; $i < strlen($bits); $i++)
	{
		$bytes[$i >> 3] |= ((int) $bits[$i]) << ($i & 7);
	}
	return $bytes;
}

// gives false if the data isn't valid
function inflate($data)
{
	try
	{
		return gzinflate($data);
	}
	catch(ErrorException $e)
	{
		return false;
	}
}

// size, kinds, repeat, md5 of the data, size and md5 with Huffman, and with Deflate. The same as in CompressionTest.java, they have to make the same bytes
$compressed = [
	[0, 1, 0, 'd41d8cd98f00b204e9800998ecf8427e', 2, '598f4fe64aefab8f00bcbea4c9239abf', 2, '598f4fe64aefab8f00bcbea4c9239abf'],
	[1, 5, 0, '8666683506aacd900bbd5a74ac4edf68', 3, '8768aab1453a0b438a347f176b03d088', 3, '8768aab1453a0b438a347f176b03d088'],
	[50, 4, 0, 'e260358e2bd544bb74d351d4e4991e1b', 40, '0dc406cb0b21c362af4f9789a8bddd14', 40, '0dc406cb0b21c362af4f9789a8bddd14'],
	[300, 20, 9, '50608d913530c31f93a3a5e38c2ae2fe', 236, '2b6a6028d716cd58de4cf7247b7d9756', 176, 'c86534e0dfde2b06dbb310f700abd64c'],
	[300, 256, 0, '0ee2ffdb88220d10c7aa893883083c3a', 305, 'edd6b315b129ab122a7b976dfa1b0205', 305, 'edd6b315b129ab122a7b976dfa1b0205'],
	[5000, 60, 8, '90803338d6d5d6af0b4275205407439a', 4168, '4815fa0d8708675a97ea2ed3139194e8', 2035, '25db78e93b0d8c54d1a0817576761404'],
	[70000, 200, 15, 'f1e106b8b4ae6354c5bf303cb1e9c657', 63178, 'd4cb318f1490a69ced8ab24dfafc24c4', 46005, 'ec51dddc3ed944aceaeb36ea8d3175aa'],
	[100000, 3, 0, 'cdb8081f3bc617ddb15b86b251e580e7', 35789, '5024d72b6e73b4bbc9dd55dbc3393388', 42382, '2940a3d42746ced8dca515c563c39e4f'],
	[200000, 256, 40, '881f75c4585a21e134887a5620c961ca', 182595, 'acffe798bb2c0aa67bb6db37d5c2bd7f', 155072, '98f9f57980eb12d39a3f7bf5cfbe4379'],
];

test('deflate and huffman give the same as Java', function() use ($compressed)
{
	$text = LowEntry::stringToBytesUtf8(str_repeat('Low Entry ', 100));
	same('0300', hexOf(LowEntry::compressHuffman([])));
	same('0300', hexOf(LowEntry::compressDeflateV1([])));
	same('4b0400', hexOf(LowEntry::compressDeflateV1([97])));
	same('f3c92f5770cd2b29aa0400', hexOf(LowEntry::compressHuffman(LowEntry::stringToBytesUtf8('Low Entry'))));
	same('f3c92f5770cd2b29aa5418658db24659c3950500', hexOf(LowEntry::compressDeflateV1($text)));
	same($text, LowEntry::decompressDeflateV1(LowEntry::hexToBytes('f3c92f5770cd2b29aa5418658db24659c3950500')));
	foreach($compressed as $result)
	{
		$data = sample($result[0], $result[1], $result[2]);
		$what = 'size ' . $result[0];
		same($result[3], md5(text($data)), 'the data itself');
		$huffman = LowEntry::compressHuffman($data);
		same($result[4], count($huffman), $what);
		same($result[5], md5(text($huffman)), $what);
		same($data, LowEntry::decompressHuffman($huffman), $what);
		$deflated = LowEntry::compressDeflateV1($data);
		same($result[6], count($deflated), $what);
		same($result[7], md5(text($deflated)), $what);
		same($data, LowEntry::decompressDeflateV1($deflated), $what);
	}
});

test('deflate for every kind of data', function()
{
	foreach([1, 2, 3, 4, 5, 10, 31, 32, 33, 255, 256, 257, 258, 259, 260, 1000, 16383, 16384, 16385, 40000] as $size)
	{
		foreach([noise($size, $size), array_fill(0, $size, 0), sample($size, 60, 8), sample($size, 3, 0)] as $data)
		{
			$huffman = LowEntry::compressHuffman($data);
			same($data, LowEntry::decompressHuffman($huffman), "huffman, size $size");
			$deflated = LowEntry::compressDeflateV1($data);
			same($data, LowEntry::decompressDeflateV1($deflated), "deflate, size $size");
			if(function_exists('gzinflate'))
			{
				same(text($data), gzinflate(text($huffman)), "huffman with zlib, size $size");
				same(text($data), gzinflate(text($deflated)), "deflate with zlib, size $size");
				foreach([0, 1, 6, 9] as $level)
				{
					same($data, LowEntry::decompressDeflateV1(LowEntry::stringToBytesUtf8(gzdeflate(text($data), $level))), "of zlib, size $size, level $level");
				}
			}
		}
	}
});

test('maximum size', function()
{
	foreach([1, 2, 14, 15, 16, 33, 300, 5000, 70000] as $size)
	{
		foreach([noise($size, $size), array_fill(0, $size, 0), sample($size, 60, 8), sample($size, 3, 0)] as $data)
		{
			$lzf = LowEntry::compressLzf($data);
			$huffman = LowEntry::compressHuffman($data);
			$deflated = LowEntry::compressDeflateV1($data);
			foreach([0, -1, $size, $size + 1] as $limit)
			{
				same($data, LowEntry::decompressLzf($lzf, $limit), "lzf, size $size, limit $limit");
				same($data, LowEntry::decompressHuffman($huffman, $limit), "huffman, size $size, limit $limit");
				same($data, LowEntry::decompressDeflateV1($deflated, $limit), "deflate, size $size, limit $limit");
			}
			foreach([$size - 1, (int) ($size / 2), 1] as $limit)
			{
				if(($limit <= 0) || ($limit >= $size))
				{
					continue;
				}
				same([], LowEntry::decompressLzf($lzf, $limit), "lzf, size $size, limit $limit");
				same([], LowEntry::decompressHuffman($huffman, $limit), "huffman, size $size, limit $limit");
				same([], LowEntry::decompressDeflateV1($deflated, $limit), "deflate, size $size, limit $limit");
			}
		}
	}
	
	// more bytes than the size that it says
	$longer = LowEntry::hexToBytes('0103046162636465');
	same([97, 98, 99, 100, 101], LowEntry::decompressLzf($longer));
	same([97, 98, 99, 100, 101], LowEntry::decompressLzf($longer, 5));
	same([], LowEntry::decompressLzf($longer, 4));
});

test('deflate refuses invalid data', function()
{
	$invalid = [
		'unknown kind of block' => bits('1 11 00000'),
		'size of a stored block is wrong' => LowEntry::hexToBytes('0101000000'),
		'stored block is cut off' => LowEntry::hexToBytes('010200fdff61'),
		'stored block without a size' => LowEntry::hexToBytes('0102'),
		'no last block' => LowEntry::hexToBytes('000000ffff'),
		'no end of the block' => bits('1 10 10010001'),
		'symbol 286 does not exist' => bits('1 10 11000110 0000000 00'),
		'distance symbol 30 does not exist' => bits('1 10 10010001 0000001 11110 0000000'),
		'distance before the start' => bits('1 10 10010001 0000001 00001 0000000 00'),
		'287 literal codes' => bits('1 01 01111 00000 0000 000000000000'),
		'31 distance codes' => bits('1 01 00000 01111 0000 000000000000'),
		'no codes for the lengths' => bits('1 01 00000 00000 0000 000 000 000 000 0000'),
		'too many codes for the lengths' => bits('1 01 00000 00000 0000 100 100 100 000 0000'),
		'not enough codes for the lengths' => bits('1 01 00000 00000 0000 010 000 000 000 0000'),
		'repeats a length before the first one' => bits('1 01 00000 00000 0000 100 100 000 000 0 00 0000'),
		'repeats more lengths than there are' => bits('1 01 00000 00000 0000 000 100 100 000 1 1111111 1 1111111'),
		'no code for the end of the block' => bits('1 01 00000 00000 0000 000 100 100 000 1 1111111 1 1011011 0000'),
	];
	foreach($invalid as $what => $data)
	{
		same([], LowEntry::decompressDeflateV1($data), $what);
	}
	same([], LowEntry::decompressDeflateV1([]), 'nothing');
	$good = LowEntry::compressDeflateV1(sample(3000, 60, 8));
	same([], LowEntry::decompressDeflateV1(array_merge($good, [0])), 'something after the end');
	for($size = 0; $size < count($good); $size += 7)
	{
		same([], LowEntry::decompressDeflateV1(array_slice($good, 0, $size)), "cut off after $size");
	}
	foreach([null, 'text', 5] as $data)
	{
		same([], LowEntry::compressDeflateV1($data));
		same([], LowEntry::decompressDeflateV1($data));
		same([], LowEntry::compressHuffman($data));
		same([], LowEntry::decompressHuffman($data));
	}
});

test('damaged deflate data gives the same as zlib', function()
{
	$samples = [LowEntry::compressDeflateV1(sample(400, 40, 6)), LowEntry::compressHuffman(sample(300, 4, 0)), LowEntry::compressDeflateV1(noise(50, 1))];
	mt_srand(1);
	for($i = 0; $i < 2000; $i++)
	{
		$data = $samples[$i % 3];
		for($changes = mt_rand(1, 3); $changes > 0; $changes--)
		{
			$data[mt_rand(0, min(mt_rand(0, 1) ? 40 : 1000, count($data)) - 1)] ^= 1 << mt_rand(0, 7);
		}
		$result = LowEntry::decompressDeflateV1($data);
		if(function_exists('gzinflate'))
		{
			$expected = inflate(text($data));
			if(($expected === false) || (count($result) > 0)) // zlib ignores data after the end, we don't accept that
			{
				same(($expected === false) ? '' : $expected, text($result), hexOf($data));
			}
		}
	}
});

test('conversions with every length', function()
{
	for($seed = 0; $seed < 50; $seed++)
	{
		$bytes = noise(8, $seed);
		$bytes[0] &= 127;
		$value = 0;
		for($length = 0; $length <= 8; $length++)
		{
			same($value, LowEntry::bytesToLong(array_slice($bytes, 0, $length)), "long, $length bytes");
			if($length <= 4)
			{
				same($value, LowEntry::bytesToInteger(array_slice($bytes, 0, $length)), "integer, $length bytes");
			}
			if($length < 8)
			{
				$value = ($value << 8) | $bytes[$length];
			}
		}
		same($bytes, LowEntry::longToBytes($value));
	}
	foreach([0.0, 1.0, -1.5, 1.0e30, -1.0e-30] as $value)
	{
		same($value, LowEntry::bytesToDouble(LowEntry::doubleToBytes($value)));
		same(true, abs($value - LowEntry::bytesToFloat(LowEntry::floatToBytes($value))) <= (abs($value) * 1.0e-6));
	}
	same([5], LowEntry::byteToBytes(5));
	same([251], LowEntry::byteToBytes(-5));
	same(5, LowEntry::bytesToByte([5, 6]));
	same(0, LowEntry::bytesToByte([]));
	same(1, LowEntry::booleanToByte(true));
	same(0, LowEntry::booleanToByte(false));
	same(true, LowEntry::byteToBoolean(1));
	same(false, LowEntry::byteToBoolean(0));
	same(false, LowEntry::byteToBoolean(2));
	same(false, LowEntry::bytesToBoolean([]));
	same('00000000 11111111 10110101', LowEntry::bytesToBinary([0, 255, 181], true));
	same([0, 255, 181], LowEntry::binaryToBytes('00000000 11111111 10110101'));
	foreach(['0', '0000000', '000000001', '0000000x', '  ', '', null] as $invalid)
	{
		same([], LowEntry::binaryToBytes($invalid));
	}
	same(true, LowEntry::areBytesEqual([1, 2], [1, 2]));
	same(false, LowEntry::areBytesEqual([1, 2], [1, 3]));
	same(false, LowEntry::areBytesEqual([1, 2], [1]));
	same(false, LowEntry::areBytesEqual(null, null));
	same([], LowEntry::stringToBytesUtf8(''));
	same('', LowEntry::bytesToStringUtf8([]));
	same("h\xc3\xa9", LowEntry::bytesToStringUtf8([104, 195, 169]));
});

test('lzf refuses invalid data', function()
{
	$invalid = [
		'only the kind' => '01',
		'unknown kind' => '02036161',
		'size 0' => '01000061',
		'size is cut off' => '0180000100',
		'a size below 128 in 4 bytes' => '018000000100616161',
		'no data' => '0105',
		'bytes are cut off' => '0105046162',
		'the length of a repeated part is missing' => '0120026162e0',
		'the distance of a repeated part is missing' => '012002616220',
		'repeats from before the start' => '010600614005',
		'a repeated part is longer than the size' => '0104026162632002',
	];
	foreach($invalid as $what => $data)
	{
		same([], LowEntry::decompressLzf(LowEntry::hexToBytes($data)), $what);
	}
	same([], LowEntry::decompressLzf([]), 'nothing');
	same([97, 98, 99], LowEntry::decompressLzf(LowEntry::hexToBytes('00616263')));
	same([97, 98, 99, 97, 98, 99], LowEntry::decompressLzf(LowEntry::hexToBytes('010602616263200261')));
	$good = LowEntry::compressLzf(sample(1000, 60, 8));
	for($size = 0; $size < count($good); $size++)
	{
		same([], LowEntry::decompressLzf(array_slice($good, 0, $size)), "cut off after $size");
	}
});

test('aes ivs are different every time', function()
{
	$ivs = [];
	for($i = 0; $i < 200; $i++)
	{
		$ivs[hexOf(array_slice(LowEntry::encryptAes(noise(16, 1), noise(32, 2)), 0, 4))] = true;
	}
	same(true, count($ivs) > 195);
});

test('rsa keys of every size work', function()
{
	foreach([64 => 10, 96 => 10, 128 => 10, 160 => 10, 192 => 10, 256 => 10, 512 => 5, 1024 => 1] as $bits => $amount)
	{
		for($i = 0; $i < $amount; $i++)
		{
			$keys = LowEntry::generateRsaKeys($bits);
			same(true, isset($keys), "bits $bits");
			if($bits >= 96)
			{
				$hash = [1, $i];
				same(true, LowEntry::verifySignatureRsa(LowEntry::signRsa($hash, $keys->privateKey), $hash, $keys->publicKey), "signature, bits $bits");
			}
			if($bits >= 512)
			{
				same(noise(20, $i), LowEntry::decryptRsa(LowEntry::encryptRsa(noise(20, $i), $keys->publicKey), $keys->privateKey), "decrypt, bits $bits");
			}
		}
	}
});

// made by Server/RsaVectors.java of the tests of the plugins
test('rsa with a key of other software', function()
{
	$public = LowEntry::bytesToRsaPublicKey(LowEntry::hexToBytes('40a1b1434a565faba33b692a26f7ac8890acd1bee572b85356fc561fb817d08966d9266fc736d4973c5bf10e97f35539227d3875ade736cb3085d4748c1a28d6c1010001'));
	$private = LowEntry::bytesToRsaPrivateKey(LowEntry::hexToBytes('40a1b1434a565faba33b692a26f7ac8890acd1bee572b85356fc561fb817d08966d9266fc736d4973c5bf10e97f35539227d3875ade736cb3085d4748c1a28d6c14061cf350156d670a1416310589a22084a5c005515bf1bb96e391e6ff9908e594ea376a48ba0579bec01412c867d38c201dc9bb0dd676490f4aa98bd0caac2117120d14833bbfd0dbaef96b04dfc82316d07f42965afc0776f0295509bef9949d96fc5c9779e660ddd7d94d71220e4c8fc004d18ff59ec5bf6e47b71e58b048f5acf'));
	for($size = 1; $size <= 30; $size++)
	{
		same(noise($size, $size), LowEntry::decryptRsa(LowEntry::encryptRsa(noise($size, $size), $public), $private), "size $size");
	}
	same(true, LowEntry::verifySignatureRsa(LowEntry::signRsa(noise(16, 1), $private), noise(16, 1), $public));
	same(false, LowEntry::verifySignatureRsa(LowEntry::signRsa(noise(16, 1), $private), noise(16, 2), $public));
	
	// known and kept: numbers can start with a zero byte here, that Java doesn't write, the key is the same
	$public2 = LowEntry::bytesToRsaPublicKey(LowEntry::rsaPublicKeyToBytes($public));
	$private2 = LowEntry::bytesToRsaPrivateKey(LowEntry::rsaPrivateKeyToBytes($private));
	same(noise(20, 1), LowEntry::decryptRsa(LowEntry::encryptRsa(noise(20, 1), $public2), $private2));
	same(true, LowEntry::verifySignatureRsa(LowEntry::signRsa(noise(16, 1), $private2), noise(16, 1), $public));
	
	// known and kept: what does not fit is left out
	same(array_slice(noise(60, 1), 0, 30), LowEntry::decryptRsa(LowEntry::encryptRsa(noise(60, 1), $public), $private));
});

test('rsa without a key or data gives nothing', function()
{
	$keys = LowEntry::generateRsaKeys(256);
	same([], LowEntry::encryptRsa([1], null));
	same([], LowEntry::decryptRsa([1], null));
	same([], LowEntry::signRsa([1], null));
	same(false, LowEntry::verifySignatureRsa([1], [1], null));
	same([], LowEntry::encryptRsa(null, $keys->publicKey));
	same([], LowEntry::decryptRsa(null, $keys->privateKey));
	same([], LowEntry::signRsa(noise(64, 1), $keys->privateKey));
	same([], LowEntry::encryptAes(null, [1]));
	same([], LowEntry::decryptAes(null, [1]));
	for($size = 0; $size < 60; $size++)
	{
		LowEntry::decryptAes(noise($size, $size), [1, 2, 3], true);
		LowEntry::decryptAes(noise($size, $size), [], false);
		LowEntry::bytesToRsaPublicKey(noise($size, $size));
		LowEntry::bytesToRsaPrivateKey(noise($size, $size));
	}
});

test('aes ivs are not predictable', function()
{
	$ivs = [];
	for($i = 0; $i < 3; $i++)
	{
		mt_srand(1);
		$ivs[] = LowEntry::bytesToHex(array_slice(LowEntry::encryptAes(noise(16, 1), noise(32, 2)), 0, 4));
	}
	same(3, count(array_unique($ivs)));
});

test('random bytes', function()
{
	same([], LowEntry::randomBytes(0));
	same([], LowEntry::randomBytes(-5));
	$bytes = LowEntry::randomBytes(20000);
	same(range(0, 19999), array_keys($bytes));
	same(256, count(array_unique($bytes)));
	same(0, min($bytes));
	same(255, max($bytes));
});

test('rsa keys are not predictable', function()
{
	mt_srand(1);
	$a = LowEntry::rsaPrivateKeyToBytes(LowEntry::generateRsaKeys(256)->privateKey);
	mt_srand(1);
	$b = LowEntry::rsaPrivateKeyToBytes(LowEntry::generateRsaKeys(256)->privateKey);
	same(false, $a === $b);
});


echo "$tests tests, $failed failed\n";
exit(($failed > 0) ? 1 : 0);
