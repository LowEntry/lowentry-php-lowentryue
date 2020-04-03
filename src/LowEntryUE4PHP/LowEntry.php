<?php

namespace LowEntryUE4PHP;

use LowEntryUE4PHP\Classes\Internal\CompressionLzf;
use LowEntryUE4PHP\Classes\Internal\EncryptionAes;


class LowEntry
{
	/**
	 * @param int   $length
	 * @param mixed $defaultValue
	 *
	 * @return array
	 */
	public static function createArray($length, $defaultValue)
	{
		if($length > 0)
		{
			return array_fill(0, $length, $defaultValue);
		}
		return array();
	}
	
	/**
	 * @param array $array
	 * @param int   $newLength
	 * @param mixed $defaultValue
	 *
	 * @return array
	 */
	public static function arraysCopyOf($array, $newLength, $defaultValue)
	{
		if(count($array) > $newLength)
		{
			return array_slice($array, 0, $newLength);
		}
		else if(count($array) == $newLength)
		{
			return $array;
		}
		else
		{
			$newArray = static::createArray($newLength, $defaultValue);
			static::systemArrayCopy($array, 0, $newArray, 0, count($array));
			return $newArray;
		}
	}
	
	/**
	 * @param array $src
	 * @param int   $srcPos
	 * @param array $dest
	 * @param int   $destPos
	 * @param int   $length
	 */
	public static function systemArrayCopy($src, $srcPos, &$dest, $destPos, $length)
	{
		for($i = 0; $i < $length; $i++)
		{
			$dest[$destPos + $i] = $src[$srcPos + $i];
		}
	}
	
	/**
	 * @param int $integer
	 *
	 * @return int
	 */
	public static function castToByte($integer)
	{
		return ($integer & 255);
	}
	
	/**
	 * @param int $a
	 * @param int $b
	 *
	 * @return int
	 */
	public static function tripleShiftRight($a, $b)
	{
		if($b >= 32 || $b < -32)
		{
			$m = (int) ($b / 32);
			$b = $b - ($m * 32);
		}
		
		if($b < 0)
		{
			$b = (int) (32 + $b);
		}
		
		if($b == 0)
		{
			return (($a >> 1) & 0x7fffffff) * 2 + (($a >> $b) & 1);
		}
		
		if($a < 0)
		{
			$a = ($a >> 1);
			$a &= 0x7fffffff;
			$a |= 0x40000000;
			$a = ($a >> ($b - 1));
		}
		else
		{
			$a = ($a >> $b);
		}
		return $a;
	}
	
	
	/**
	 * @param int $length
	 *
	 * @return array Byte array
	 */
	public static function randomBytes($length)
	{
		$bytes = LowEntry::createArray($length, 0);
		for($i = 0; $i < $length; $i++)
		{
			$bytes[$i] = LowEntry::castToByte(rand());
		}
		return $bytes;
	}
	
	/**
	 * @param array $a Byte array
	 * @param array $b Byte array
	 *
	 * @return bool
	 */
	public static function areBytesEqual($a, $b)
	{
		if(!isset($a) || !isset($b))
		{
			return false;
		}
		if(count($a) != count($b))
		{
			return false;
		}
		
		$aLength = count($a);
		for($i = 0; $i < $aLength; $i++)
		{
			if($a[$i] != $b[$i])
			{
				return false;
			}
		}
		return true;
	}
	
	
	/**
	 * @param array $bytes Byte array
	 *
	 * @return string
	 */
	public static function bytesToStringUtf8($bytes)
	{
		array_unshift($bytes, 'C*');
		return call_user_func_array('pack', $bytes);
	}
	
	/**
	 * @param string $string
	 *
	 * @return array Byte array
	 */
	public static function stringToBytesUtf8($string)
	{
		return array_values(unpack('C*', $string));
	}
	
	
	/**
	 * @param array $bytes Byte array
	 *
	 * @return string
	 */
	public static function bytesToHex($bytes)
	{
		$chars = array_map('chr', $bytes);
		$bin = join($chars);
		return strtoupper(bin2hex($bin));
	}
	
	/**
	 * @param string $string
	 *
	 * @return array Byte array
	 */
	public static function hexToBytes($string)
	{
		return static::stringToBytesUtf8(pack('H*', $string));
	}
	
	
	/**
	 * @param array $bytes Byte array
	 *
	 * @return string
	 */
	public static function bytesToBase64($bytes)
	{
		$chars = array_map('chr', $bytes);
		$bin = join($chars);
		return base64_encode($bin);
	}
	
	/**
	 * @param string $string
	 *
	 * @return array Byte array
	 */
	public static function base64ToBytes($string)
	{
		return static::stringToBytesUtf8(base64_decode($string));
	}
	
	
	/**
	 * Prints a message using print_r, wrapped in pre tags.
	 *
	 * @param mixed $value
	 */
	public static function debug($value)
	{
		if(is_array($value) || is_object($value) || is_string($value))
		{
			echo '<pre>' . print_r($value, true) . '</pre>';
		}
		else
		{
			echo '<pre>' . var_export($value, true) . '</pre>';
		}
	}
	
	
	/**
	 * Compresses the given bytes with LZF.<br>
	 * <br>
	 * Mimics the UE4 blueprint.
	 *
	 * @param array $data Byte array
	 *
	 * @return array Byte array
	 */
	public static function compressLzf($data)
	{
		if(!isset($data) || !is_array($data))
		{
			return array();
		}
		return CompressionLzf::compress($data);
	}
	
	/**
	 * Tries to decompress the given bytes with LZF, returns an empty array if it fails.<br>
	 * This method will fail if the given bytes are not compressed with LZF.<br>
	 * <br>
	 * Mimics the UE4 blueprint.
	 *
	 * @param array $data Byte array
	 *
	 * @return array Byte array
	 */
	public static function decompressLzf($data)
	{
		if(!isset($data) || !is_array($data))
		{
			return array();
		}
		return CompressionLzf::decompress($data);
	}
	
	
	/**
	 * Encrypts the given bytes with AES.<br>
	 * <br>
	 * AES-128 will be used if the given key is &lt;= 16 bytes (the given key will be converted to 16 bytes then).<br>
	 * AES-192 will be used if the given key is &gt; 16 bytes and &lt;= 24 bytes (the given key will be converted to 24 bytes then).<br>
	 * AES-256 will be used if the given key is &gt; 25 bytes (the given key will be converted to 32 bytes then).<br>
	 * <br>
	 * You can choose to add a hash to the encrypted data. With it, the decryption function can determine if the data was (probably) not modified.<br>
	 * <br>
	 * Mimics the UE4 blueprint.
	 *
	 * @param array $data Byte array
	 * @param array $key  Byte array
	 * @param bool  $addValidationHash
	 *
	 * @return array Byte array
	 */
	public static function encryptAes($data, $key, $addValidationHash = false)
	{
		return EncryptionAes::encryptBytes($data, $key, $addValidationHash);
	}
	
	/**
	 * Decrypts the given bytes with AES.<br>
	 * <br>
	 * If (during encryption) you've added a hash to the data, you'll have to give pass true for 'addedValidationHash'.<br>
	 * <br>
	 * Mimics the UE4 blueprint.
	 *
	 * @param array $data Byte array
	 * @param array $key  Byte array
	 * @param bool  $addedValidationHash
	 *
	 * @return array Byte array
	 */
	public static function decryptAes($data, $key, $addedValidationHash = false)
	{
		return EncryptionAes::decryptBytes($data, $key, $addedValidationHash);
	}
}
