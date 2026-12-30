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
