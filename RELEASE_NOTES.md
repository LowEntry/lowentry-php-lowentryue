Renamed the library from LowEntryUE4 to LowEntryUE: it's now lowentry/ue-php in Composer, replace LowEntryUE4PHP with LowEntryUEPHP in your code. Everything stays compatible with the plugins and with existing data.

Security: RSA keys that were generated with older versions of this PHP library were predictable, please generate new keys. Keys generated with the plugin or with the Java library are not affected.

Fixed binaryToBytes and several other problems with PHP 8. Fixed encryptAes when encrypting empty data with a hash. Added automated tests.
