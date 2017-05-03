<?php

namespace Vendor\LowEntryUE4\Classes;


class AesKey1D
{
	/** @var int */
	public $rounds;
	/** @var array Integer array */
	public $encryptionW;
	/** @var array Integer array */
	public $decryptionW;
	
	
	/**
	 * @param int   $rounds
	 * @param array $encryptionW Integer array
	 * @param array $decryptionW Integer array
	 */
	public function __construct($rounds, $encryptionW, $decryptionW)
	{
		$this->rounds = $rounds;
		$this->encryptionW = $encryptionW;
		$this->decryptionW = $decryptionW;
	}
}
