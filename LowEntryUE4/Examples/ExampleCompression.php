<?php

namespace Vendor\LowEntryUE4\Examples;

use Vendor\LowEntryUE4\LowEntry;


// use your own autoloader here
// if you use a framework, you might have to change the namespace of every file in this library to use it in the framework you're using
spl_autoload_register(function ($class)
{
	include __DIR__ . '/../../../' . $class . '.php';
});


$bytes = LowEntry::stringToBytesUtf8('test aaaaaaaadsfdsfgaaaaaaaa test aaaaaaaaaaaaaaedsfdsfgaaaaasdgsdgaaaaaa');
LowEntry::debug(LowEntry::bytesToHex($bytes));

$compressed = LowEntry::compressLzf($bytes);
LowEntry::debug(LowEntry::bytesToHex($compressed));

$decompressed = LowEntry::decompressLzf($compressed);
LowEntry::debug(LowEntry::bytesToHex($decompressed));

$string = LowEntry::bytesToStringUtf8($decompressed);
LowEntry::debug($string);
