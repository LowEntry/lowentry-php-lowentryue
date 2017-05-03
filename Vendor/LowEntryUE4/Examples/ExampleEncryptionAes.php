<?php

namespace Vendor\LowEntryUE4\Examples;

use Vendor\LowEntryUE4\LowEntry;


// use your own autoloader here
// if you use a framework, you might have to change the namespace of every file in this library to use it in the framework you're using
spl_autoload_register(function ($class)
{
	include __DIR__ . '/../../../' . $class . '.php';
});


$key = LowEntry::stringToBytesUtf8('key');
LowEntry::debug(LowEntry::bytesToHex($key));

$data = LowEntry::stringToBytesUtf8('very top secret data');
LowEntry::debug(LowEntry::bytesToHex($data));

$encrypted = LowEntry::encryptAes($data, $key);
LowEntry::debug(LowEntry::bytesToHex($encrypted));

$decrypted = LowEntry::decryptAes($encrypted, $key);
LowEntry::debug(LowEntry::bytesToHex($decrypted));

$string = LowEntry::bytesToStringUtf8($decrypted);
LowEntry::debug($string);
