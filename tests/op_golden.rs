//! Per-op golden vectors: independent reference outputs for every built-in op.
//!
//! Each row is `(op name, case label, args, input hex, expected output hex)`.
//! Expected values are produced by independent references (Python hashlib,
//! pycryptodome, xxhash, bitwise CRC/Fletcher reference code, and libfuzzy
//! signatures) rather than by round-tripping the engine itself.
//!
//! Tests:
//! - every vector must reproduce exactly on the in-memory path and, where the
//!   op exposes a streaming handler, on the streaming path with a split input;
//! - `(op, case label)` pairs must be unique and refer to known hash ops;
//! - every hash op listed by the registry must have at least one vector.

use std::collections::{HashMap, HashSet};

use dpa::ops;

type Vector = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
    &'static str,
    &'static str,
);

const HASH_VECTORS: &[Vector] = &[
    (
        "dpa:md5",
        "abc",
        &[],
        "616263",
        "900150983cd24fb0d6963f7d28e17f72",
    ),
    (
        "dpa:sha1",
        "abc",
        &[],
        "616263",
        "a9993e364706816aba3e25717850c26c9cd0d89d",
    ),
    (
        "dpa:sha1",
        "abc-rounds2",
        &[("rounds", "2")],
        "616263",
        "0d3ced9bec10a777aec23ccc353a8c08a633045e",
    ),
    (
        "dpa:sha224",
        "abc",
        &[],
        "616263",
        "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
    ),
    (
        "dpa:sha256",
        "abc",
        &[],
        "616263",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    ),
    (
        "dpa:sha256",
        "abc-rounds2",
        &[("rounds", "2")],
        "616263",
        "4f8b42c22dd3729b519ba6f68d2da7cc5b2d606d05daed5ad5128cc03e6c6358",
    ),
    (
        "dpa:sha384",
        "abc",
        &[],
        "616263",
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
    ),
    (
        "dpa:sha512",
        "abc",
        &[],
        "616263",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    ),
    (
        "dpa:sha512",
        "abc-rounds3",
        &[("rounds", "3")],
        "616263",
        "f3ea3dce496e48ccb10e68c1ce4e9d9eb77601054e1bb70469fcf61c58c6d28fd53b34c84b21b4ea6431d5bffbe57d360f6f119db1abf4aa35f85378c3b691ee",
    ),
    (
        "dpa:sha3:224",
        "abc",
        &[],
        "616263",
        "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
    ),
    (
        "dpa:sha3:256",
        "abc",
        &[],
        "616263",
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
    ),
    (
        "dpa:sha3:384",
        "abc",
        &[],
        "616263",
        "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
    ),
    (
        "dpa:sha3:512",
        "abc",
        &[],
        "616263",
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
    ),
    (
        "dpa:blake2b:256",
        "abc",
        &[],
        "616263",
        "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
    ),
    (
        "dpa:blake2b:384",
        "abc",
        &[],
        "616263",
        "6f56a82c8e7ef526dfe182eb5212f7db9df1317e57815dbda46083fc30f54ee6c66ba83be64b302d7cba6ce15bb556f4",
    ),
    (
        "dpa:blake2b:512",
        "abc",
        &[],
        "616263",
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
    ),
    (
        "dpa:blake2s:256",
        "abc",
        &[],
        "616263",
        "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
    ),
    (
        "dpa:shake",
        "128-len16",
        &[("variant", "128"), ("length", "16")],
        "616263",
        "5881092dd818bf5cf8a3ddb793fbcba7",
    ),
    (
        "dpa:shake",
        "256-default",
        &[],
        "616263",
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739",
    ),
    (
        "dpa:md4",
        "abc",
        &[],
        "616263",
        "a448017aaf21d8525fc10ae87aa6729d",
    ),
    (
        "dpa:ripemd160",
        "abc",
        &[],
        "616263",
        "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc",
    ),
    (
        "dpa:keccak",
        "variant224",
        &[("variant", "224")],
        "616263",
        "c30411768506ebe1c2871b1ee2e87d38df342317300a9b97a95ec6a8",
    ),
    (
        "dpa:keccak",
        "variant256",
        &[("variant", "256")],
        "616263",
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
    ),
    (
        "dpa:keccak",
        "variant384",
        &[("variant", "384")],
        "616263",
        "f7df1165f033337be098e7d288ad6a2f74409d7a60b49c36642218de161b1f99f8c681e4afaf31a34db29fb763e3c28e",
    ),
    (
        "dpa:keccak",
        "variant512",
        &[("variant", "512")],
        "616263",
        "18587dc2ea106b9a1563e32b3312421ca164c7f1f07bc922a9c83d77cea3a1e5d0c69910739025372dc14ac9642629379540c17e2a65b19d77aa511a9d00bb96",
    ),
    (
        "dpa:sm3",
        "abc",
        &[],
        "616263",
        "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
    ),
    (
        "dpa:whirlpool",
        "abc",
        &[],
        "616263",
        "4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5",
    ),
    ("dpa:xxhash32", "abc", &[], "616263", "32d153ff"),
    (
        "dpa:xxhash32",
        "abc-seed42",
        &[("seed", "42")],
        "616263",
        "0147abfe",
    ),
    ("dpa:xxhash64", "abc", &[], "616263", "44bc2cf5ad770999"),
    (
        "dpa:xxhash64",
        "abc-seed42",
        &[("seed", "42")],
        "616263",
        "13c1d910702770e6",
    ),
    ("dpa:adler32", "abc", &[], "616263", "024d0127"),
    ("dpa:fletcher16", "abc", &[], "616263", "4c27"),
    ("dpa:fletcher32", "abc", &[], "616263", "c32761c5"),
    ("dpa:fletcher8", "abc", &[], "616263", "19"),
    ("dpa:fletcher64", "abc", &[], "616263", "0063626100636261"),
    ("dpa:fletcher16", "empty", &[], "", "ffff"),
    ("dpa:fletcher32", "odd-len", &[], "6162636465", "eb54c52b"),
    (
        "dpa:fletcher64",
        "nonmultiple4",
        &[],
        "6162636465",
        "c8c6c527646362c6",
    ),
    ("dpa:crc16", "arc", &[], "313233343536373839", "bb3d"),
    (
        "dpa:crc16",
        "modbus",
        &[("variant", "modbus")],
        "313233343536373839",
        "4b37",
    ),
    (
        "dpa:crc16",
        "maxim",
        &[("variant", "maxim")],
        "313233343536373839",
        "44c2",
    ),
    (
        "dpa:crc16",
        "usb",
        &[("variant", "usb")],
        "313233343536373839",
        "b4c8",
    ),
    (
        "dpa:crc16",
        "ccitt-false",
        &[("variant", "ccitt-false")],
        "313233343536373839",
        "29b1",
    ),
    (
        "dpa:crc16",
        "xmodem",
        &[("variant", "xmodem")],
        "313233343536373839",
        "31c3",
    ),
    (
        "dpa:crc16",
        "ccitt-true",
        &[("variant", "ccitt-true")],
        "313233343536373839",
        "2189",
    ),
    (
        "dpa:crc16",
        "kermit",
        &[("variant", "kermit")],
        "313233343536373839",
        "2189",
    ),
    (
        "dpa:crc16",
        "x-25",
        &[("variant", "x-25")],
        "313233343536373839",
        "906e",
    ),
    (
        "dpa:crc16",
        "dnp",
        &[("variant", "dnp")],
        "313233343536373839",
        "ea82",
    ),
    (
        "dpa:crc16",
        "buypass",
        &[("variant", "buypass")],
        "313233343536373839",
        "fee8",
    ),
    (
        "dpa:crc16",
        "gsm",
        &[("variant", "gsm")],
        "313233343536373839",
        "ce3c",
    ),
    (
        "dpa:crc16",
        "dect-r",
        &[("variant", "dect-r")],
        "313233343536373839",
        "007e",
    ),
    (
        "dpa:crc16",
        "riello",
        &[("variant", "riello")],
        "313233343536373839",
        "63d0",
    ),
    (
        "dpa:crc16",
        "spi-fujitsu",
        &[("variant", "spi-fujitsu")],
        "313233343536373839",
        "e5cc",
    ),
    (
        "dpa:crc16",
        "t10-dif",
        &[("variant", "t10-dif")],
        "313233343536373839",
        "d0db",
    ),
    (
        "dpa:crc16",
        "teledisk",
        &[("variant", "teledisk")],
        "313233343536373839",
        "0fb3",
    ),
    (
        "dpa:crc16",
        "genibus",
        &[("variant", "genibus")],
        "313233343536373839",
        "d64e",
    ),
    (
        "dpa:crc16",
        "ibm-3740",
        &[("variant", "ibm-3740")],
        "313233343536373839",
        "29b1",
    ),
    (
        "dpa:crc16",
        "ibm-sdlc",
        &[("variant", "ibm-sdlc")],
        "313233343536373839",
        "906e",
    ),
    (
        "dpa:crc16",
        "mcrf4xx",
        &[("variant", "mcrf4xx")],
        "313233343536373839",
        "6f91",
    ),
    ("dpa:crc32", "pkzip", &[], "313233343536373839", "cbf43926"),
    (
        "dpa:crc32",
        "iso-hdlc",
        &[("variant", "iso-hdlc")],
        "313233343536373839",
        "cbf43926",
    ),
    (
        "dpa:crc32",
        "bzip2",
        &[("variant", "bzip2")],
        "313233343536373839",
        "fc891918",
    ),
    (
        "dpa:crc32",
        "mpeg-2",
        &[("variant", "mpeg-2")],
        "313233343536373839",
        "0376e6e7",
    ),
    (
        "dpa:crc32",
        "posix",
        &[("variant", "posix")],
        "313233343536373839",
        "765e7680",
    ),
    (
        "dpa:crc32",
        "xfer",
        &[("variant", "xfer")],
        "313233343536373839",
        "bd0be338",
    ),
    (
        "dpa:crc32",
        "jamcrc",
        &[("variant", "jamcrc")],
        "313233343536373839",
        "340bc6d9",
    ),
    (
        "dpa:crc32",
        "c",
        &[("variant", "c")],
        "313233343536373839",
        "e3069283",
    ),
    (
        "dpa:crc32",
        "d",
        &[("variant", "d")],
        "313233343536373839",
        "87315576",
    ),
    (
        "dpa:crc32",
        "q",
        &[("variant", "q")],
        "313233343536373839",
        "3010bf7f",
    ),
    (
        "dpa:crc32",
        "xz",
        &[("variant", "xz")],
        "313233343536373839",
        "cbf43926",
    ),
    (
        "dpa:crc32",
        "autosar",
        &[("variant", "autosar")],
        "313233343536373839",
        "1697d06a",
    ),
    (
        "dpa:crc32c",
        "castagnoli",
        &[],
        "313233343536373839",
        "e3069283",
    ),
    (
        "dpa:crc32c",
        "iscsi",
        &[("variant", "iscsi")],
        "313233343536373839",
        "e3069283",
    ),
    (
        "dpa:crc32c",
        "nvme",
        &[("variant", "nvme")],
        "313233343536373839",
        "e3069283",
    ),
    ("dpa:crc32", "abc-default", &[], "616263", "352441c2"),
    ("dpa:crc16", "abc-default", &[], "616263", "9738"),
    (
        "dpa:nt-hash",
        "Password",
        &[],
        "50617373776f7264",
        "a4f49c406510bdcab6824ee7c30fd852",
    ),
    (
        "dpa:lm-hash",
        "Password",
        &[],
        "50617373776f7264",
        "e52cac67419a9a224a3b108f3fa6cb6d",
    ),
    ("dpa:luhn", "check-digit", &[], "37393932373339383731", "33"),
    (
        "dpa:luhn",
        "append",
        &[("mode", "append")],
        "37393932373339383731",
        "3739393237333938373133",
    ),
    (
        "dpa:luhn",
        "verify-ok",
        &[("mode", "verify")],
        "3739393237333938373133",
        "74727565",
    ),
    (
        "dpa:luhn",
        "verify-bad",
        &[("mode", "verify")],
        "3739393237333938373134",
        "66616c7365",
    ),
    ("dpa:ssdeep", "a", &[], "61", "333a453a45"),
    (
        "dpa:ssdeep:compare",
        "default",
        &[],
        "333a464a4b4b49554b6163743a46484947692c333a464a4b4b49554b616a743a4648494769",
        "3930",
    ),
];

const GENERATE_VECTORS: &[Vector] = &[
    (
        "dpa:de:bruijn",
        "default-k2-n3",
        &[],
        "",
        "3030303130313131",
    ),
    (
        "dpa:de:bruijn",
        "k3-n2",
        &[("size", "3"), ("order", "2")],
        "",
        "303031303231313232",
    ),
    (
        "dpa:de:bruijn",
        "k4-n3",
        &[("size", "4"), ("order", "3")],
        "",
        "30303031303032303033303131303132303133303231303232303233303331303332303333313131323131333132323132333133323133333232323332333333",
    ),
    (
        "dpa:filetime:from:unix",
        "0-default-hex",
        &[],
        "30",
        "30303830336564356465623139643031",
    ),
    (
        "dpa:filetime:from:unix",
        "0-dec",
        &[("format", "dec")],
        "30",
        "313136343434373336303030303030303030",
    ),
    (
        "dpa:filetime:from:unix",
        "1700000000-hex",
        &[],
        "31373030303030303030",
        "30303030366463363437313764613031",
    ),
    (
        "dpa:filetime:from:unix",
        "1700000000500-ms-dec",
        &[("unit", "ms"), ("format", "dec")],
        "31373030303030303030353030",
        "313333343434373336303030303030303030",
    ),
    (
        "dpa:filetime:from:unix",
        "1700000000500000-us-hex",
        &[("unit", "us")],
        "31373030303030303030353030303030",
        "30303030366463363437313764613031",
    ),
    (
        "dpa:filetime:to:date",
        "epoch-hex",
        &[],
        "307830303830336564356465623139643031",
        "313937302d30312d30312030303a30303a3030",
    ),
    (
        "dpa:filetime:to:date",
        "epoch-dec",
        &[],
        "313136343434373336303030303030303030",
        "313937302d30312d30312030303a30303a3030",
    ),
    (
        "dpa:filetime:to:date",
        "1700000000-ticks",
        &[],
        "313333343434373336303030303030303030",
        "323032332d31312d31342032323a31333a3230",
    ),
    (
        "dpa:filetime:to:date",
        "epoch-us-unit",
        &[("unit", "us")],
        "3131363434343733363030303030303030",
        "313937302d30312d30312030303a30303a3030",
    ),
    (
        "dpa:filetime:to:date",
        "epoch-ms-unit",
        &[("unit", "ms")],
        "3131363434343733363030303030",
        "313937302d30312d30312030303a30303a3030",
    ),
    (
        "dpa:filetime:to:date",
        "epoch-s-unit",
        &[("unit", "s")],
        "3131363434343733363030",
        "313937302d30312d30312030303a30303a3030",
    ),
    (
        "dpa:timestamp:to:date",
        "0",
        &[],
        "30",
        "313937302d30312d30312030303a30303a3030",
    ),
    (
        "dpa:timestamp:to:date",
        "1700000000",
        &[],
        "31373030303030303030",
        "323032332d31312d31342032323a31333a3230",
    ),
    (
        "dpa:timestamp:to:date",
        "negative",
        &[],
        "2d31",
        "313936392d31322d33312032333a35393a3539",
    ),
    (
        "dpa:timestamp:to:date",
        "ms-unit",
        &[("unit", "ms")],
        "31373030303030303030353030",
        "323032332d31312d31342032323a31333a3230",
    ),
    (
        "dpa:timestamp:to:date",
        "us-unit",
        &[("unit", "us")],
        "31373030303030303030353030303030",
        "323032332d31312d31342032323a31333a3230",
    ),
    (
        "dpa:timestamp:to:date",
        "ns-unit",
        &[("unit", "ns")],
        "31373030303030303030353030303030303030",
        "323032332d31312d31342032323a31333a3230",
    ),
    (
        "dpa:timestamp:to:date",
        "leap-day",
        &[],
        "31373039313634383030",
        "323032342d30322d32392030303a30303a3030",
    ),
    (
        "dpa:uuid",
        "v3-dns-example",
        &[
            ("version", "3"),
            ("namespace", "dns"),
            ("name", "example.com"),
        ],
        "",
        "39303733393236622d393239662d333163322d616263392d666164373761653365386562",
    ),
    (
        "dpa:uuid",
        "v5-dns-example",
        &[
            ("version", "5"),
            ("namespace", "dns"),
            ("name", "example.com"),
        ],
        "",
        "63666266663064312d393337352d353638352d393638632d343863653862313561653137",
    ),
    (
        "dpa:uuid",
        "v3-url",
        &[
            ("version", "3"),
            ("namespace", "url"),
            ("name", "https://dpa.example/x"),
        ],
        "",
        "33363435316261652d363531652d333039382d396531392d616263376666303839316131",
    ),
    (
        "dpa:uuid",
        "v5-full-ns-dashed",
        &[
            ("version", "5"),
            ("namespace", "6ba7b812-9dad-11d1-80b4-00c04fd430c8"),
            ("name", "dpa"),
        ],
        "",
        "63663937633939612d613534642d356636332d393539622d313736646537666438633239",
    ),
    (
        "dpa:hotp",
        "rfc4226-counter0",
        &[("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")],
        "",
        "373535323234",
    ),
    (
        "dpa:hotp",
        "rfc4226-counter1",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("counter", "1"),
        ],
        "",
        "323837303832",
    ),
    (
        "dpa:hotp",
        "rfc4226-counter2",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("counter", "2"),
        ],
        "",
        "333539313532",
    ),
    (
        "dpa:hotp",
        "rfc4226-counter3",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("counter", "3"),
        ],
        "",
        "393639343239",
    ),
    (
        "dpa:hotp",
        "rfc4226-counter4",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("counter", "4"),
        ],
        "",
        "333338333134",
    ),
    (
        "dpa:hotp",
        "rfc4226-counter5",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("counter", "5"),
        ],
        "",
        "323534363736",
    ),
    (
        "dpa:hotp",
        "rfc4226-counter6",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("counter", "6"),
        ],
        "",
        "323837393232",
    ),
    (
        "dpa:hotp",
        "rfc4226-counter7",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("counter", "7"),
        ],
        "",
        "313632353833",
    ),
    (
        "dpa:hotp",
        "rfc4226-counter8",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("counter", "8"),
        ],
        "",
        "333939383731",
    ),
    (
        "dpa:hotp",
        "rfc4226-counter9",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("counter", "9"),
        ],
        "",
        "353230343839",
    ),
    (
        "dpa:hotp",
        "sha256-digits8-counter1",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("algo", "sha256"),
            ("digits", "8"),
            ("counter", "1"),
        ],
        "",
        "3332323437333734",
    ),
    (
        "dpa:hotp",
        "sha512-digits7-counter9",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("algo", "sha512"),
            ("digits", "7"),
            ("counter", "9"),
        ],
        "",
        "33363433343039",
    ),
    (
        "dpa:totp",
        "rfc6238-59-sha1",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("algo", "sha1"),
            ("digits", "8"),
            ("time", "59"),
        ],
        "",
        "3934323837303832",
    ),
    (
        "dpa:totp",
        "rfc6238-59-sha256",
        &[
            (
                "key",
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====",
            ),
            ("algo", "sha256"),
            ("digits", "8"),
            ("time", "59"),
        ],
        "",
        "3436313139323436",
    ),
    (
        "dpa:totp",
        "rfc6238-59-sha512",
        &[
            (
                "key",
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=",
            ),
            ("algo", "sha512"),
            ("digits", "8"),
            ("time", "59"),
        ],
        "",
        "3930363933393336",
    ),
    (
        "dpa:totp",
        "rfc6238-1111111109-sha1",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("algo", "sha1"),
            ("digits", "8"),
            ("time", "1111111109"),
        ],
        "",
        "3037303831383034",
    ),
    (
        "dpa:totp",
        "rfc6238-1111111109-sha256",
        &[
            (
                "key",
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====",
            ),
            ("algo", "sha256"),
            ("digits", "8"),
            ("time", "1111111109"),
        ],
        "",
        "3638303834373734",
    ),
    (
        "dpa:totp",
        "rfc6238-1111111109-sha512",
        &[
            (
                "key",
                "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA=",
            ),
            ("algo", "sha512"),
            ("digits", "8"),
            ("time", "1111111109"),
        ],
        "",
        "3235303931323031",
    ),
    (
        "dpa:totp",
        "rfc6238-1234567890-sha1",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("algo", "sha1"),
            ("digits", "8"),
            ("time", "1234567890"),
        ],
        "",
        "3839303035393234",
    ),
    (
        "dpa:totp",
        "default-digits6-time59",
        &[("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), ("time", "59")],
        "",
        "323837303832",
    ),
    (
        "dpa:totp",
        "period60-time60-digits6",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("period", "60"),
            ("time", "60"),
        ],
        "",
        "323837303832",
    ),
    (
        "dpa:totp",
        "epoch100-time159-digits7",
        &[
            ("key", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            ("epoch", "100"),
            ("digits", "7"),
            ("time", "159"),
        ],
        "",
        "34323837303832",
    ),
];

// Codec-category golden vectors (65 ops: text/base codecs, JSON/CSV/XML/YAML,
// compression, and PEM/JWK/key-format bridges). Expected outputs come from
// independent Python references (stdlib base64/zlib/gzip/bz2/lzma/brotli/csv/
// json/encodings, base58, cryptography, RFC 9285/ascii85/z85 formulas) except
// compressed streams and YAML rendering, whose exact bytes are pinned after an
// independent Python decompressor / yaml.safe_load check. Decompress vectors
// use Python-produced streams so the decoder is checked against a foreign
// encoder, not just dpa's own output.
const CODEC_VECTORS: &[Vector] = &[
    (
        "dpa:base64:encode",
        "hello",
        &[],
        "68656c6c6f",
        "614756736247383d",
    ),
    (
        "dpa:base64:encode",
        "url-alphabet-pad",
        &[("alphabet", "url")],
        "fbfffe01",
        "2d5f5f2d41513d3d",
    ),
    (
        "dpa:base64:encode",
        "custom-pad",
        &[("alphabet", "A-Za-z0-9+/"), ("pad", ".")],
        "6162636465",
        "59574a6a5a47552e",
    ),
    (
        "dpa:base64:decode",
        "hello",
        &[],
        "614756736247383d",
        "68656c6c6f",
    ),
    (
        "dpa:base64:decode",
        "ignore-non-alphabet",
        &[("ignore_non_alphabet", "true")],
        "6147215673206247383d",
        "68656c6c6f",
    ),
    (
        "dpa:base64:decode",
        "loose-missing-pad",
        &[("strict_mode", "false")],
        "5951",
        "61",
    ),
    (
        "dpa:base64:url:encode",
        "binary",
        &[],
        "fbfffe01",
        "2d5f5f2d41513d3d",
    ),
    (
        "dpa:base64:url:decode",
        "binary",
        &[],
        "2d5f5f2d41513d3d",
        "fbfffe01",
    ),
    (
        "dpa:base32:encode",
        "foobar",
        &[],
        "666f6f626172",
        "4d5a5857365954424f493d3d3d3d3d3d",
    ),
    (
        "dpa:base32:encode",
        "extended-hex",
        &[("alphabet", "extended-hex")],
        "666f6f626172",
        "43504e4d554f4a3145383d3d3d3d3d3d",
    ),
    (
        "dpa:base32:encode",
        "crockford-nopad",
        &[("alphabet", "crockford")],
        "666f6f626172",
        "4353515059524b314538",
    ),
    (
        "dpa:base32:decode",
        "foobar",
        &[],
        "4d5a5857365954424f493d3d3d3d3d3d",
        "666f6f626172",
    ),
    (
        "dpa:base32:decode",
        "ignore-strict-false",
        &[("ignore_non_alphabet", "true")],
        "4d5a215857365954424f493d3d3d3d3d3d",
        "666f6f626172",
    ),
    (
        "dpa:base45:encode",
        "hello-bang",
        &[],
        "48656c6c6f2121",
        "2536392056443932455830",
    ),
    ("dpa:base45:encode", "ab", &[], "4142", "424238"),
    (
        "dpa:base45:encode",
        "base-45",
        &[],
        "626173652d3435",
        "554a434c51453757353831",
    ),
    (
        "dpa:base45:encode",
        "ietf",
        &[],
        "6965746621",
        "5145443857455830",
    ),
    (
        "dpa:base45:decode",
        "hello-bang",
        &[],
        "2536392056443932455830",
        "48656c6c6f2121",
    ),
    (
        "dpa:base45:decode",
        "ab-ignore",
        &[("ignore_non_alphabet", "true")],
        "42214238",
        "4142",
    ),
    (
        "dpa:base45:decode",
        "base-45",
        &[],
        "554a434c51453757353831",
        "626173652d3435",
    ),
    (
        "dpa:base58:encode",
        "hello-world",
        &[],
        "48656c6c6f20576f726c64",
        "4a7846313254727755503435424d64",
    ),
    (
        "dpa:base58:encode",
        "leading-zero",
        &[],
        "00000102",
        "31313554",
    ),
    (
        "dpa:base58:decode",
        "hello-world",
        &[],
        "4a7846313254727755503435424d64",
        "48656c6c6f20576f726c64",
    ),
    (
        "dpa:base58:decode",
        "leading-zero",
        &[],
        "31313554",
        "00000102",
    ),
    (
        "dpa:base62:encode",
        "hello",
        &[],
        "48656c6c6f",
        "35545033503376",
    ),
    (
        "dpa:base62:encode",
        "zeros",
        &[],
        "0000616263",
        "3030516d494e",
    ),
    (
        "dpa:base62:decode",
        "hello",
        &[],
        "35545033503376",
        "48656c6c6f",
    ),
    (
        "dpa:base62:decode",
        "zeros-ignore",
        &[("ignore_non_alphabet", "true")],
        "303021516d494e",
        "0000616263",
    ),
    (
        "dpa:base85:encode",
        "ascii85",
        &[],
        "48656c6c6f2c20576f726c6421",
        "3837635552445f2a23344466545a292b54",
    ),
    (
        "dpa:base85:encode",
        "ascii85-zeros",
        &[],
        "00000000616263",
        "7a403a455e",
    ),
    (
        "dpa:base85:decode",
        "ascii85",
        &[],
        "3837635552445f2a23344466545a292b54",
        "48656c6c6f2c20576f726c6421",
    ),
    (
        "dpa:base85:decode",
        "z85",
        &[("alphabet", "z85")],
        "6e6d3d514e7a2e39326a7a2f50563861552b2d64",
        "48656c6c6f2c20576f726c6421313233",
    ),
    (
        "dpa:base85:encode",
        "z85",
        &[("alphabet", "z85")],
        "48656c6c6f2c20576f726c6421313233",
        "6e6d3d514e7a2e39326a7a2f50563861552b2d64",
    ),
    (
        "dpa:hex:encode",
        "default",
        &[],
        "00ff4869",
        "3030666634383639",
    ),
    (
        "dpa:hex:encode",
        "upper-colon",
        &[("delimiter", "colon"), ("uppercase", "true")],
        "00ff4869",
        "30303a46463a34383a3639",
    ),
    (
        "dpa:hex:encode",
        "bpl-space",
        &[("delimiter", "space"), ("bytes_per_line", "8")],
        "00010203040506070809",
        "30302030312030322030332030342030352030362030370a3038203039",
    ),
    (
        "dpa:hex:decode",
        "default",
        &[],
        "3030666634383639",
        "00ff4869",
    ),
    (
        "dpa:hex:decode",
        "delim-ignore",
        &[("delimiter", "space"), ("ignore_non_alphabet", "true")],
        "303020666621203438203639",
        "00ff4869",
    ),
    (
        "dpa:url:encode",
        "default",
        &[],
        "6120622b632f643f7e",
        "612532306225324263253246642533467e",
    ),
    (
        "dpa:url:encode",
        "plus-no-preserve",
        &[("preserve_unreserved", "false"), ("use_plus", "true")],
        "612d625f637e2064",
        "6125324462253546632537452b64",
    ),
    (
        "dpa:url:decode",
        "percent",
        &[],
        "6125323062253242254534254238254144",
        "6120622be4b8ad",
    ),
    (
        "dpa:url:decode",
        "plus",
        &[("use_plus", "true")],
        "612b62253242",
        "6120622b",
    ),
    (
        "dpa:utf8:escape",
        "default",
        &[],
        "61206225e4b8ad",
        "612062253235254534254238254144",
    ),
    (
        "dpa:utf8:escape",
        "all-lower",
        &[("encode_all", "true"), ("uppercase", "false")],
        "4162",
        "253431253632",
    ),
    (
        "dpa:utf8:unescape",
        "default",
        &[],
        "6125323062253235254534254238254144",
        "61206225e4b8ad",
    ),
    (
        "dpa:binary:encode",
        "default",
        &[],
        "00a5",
        "30303030303030303130313030313031",
    ),
    (
        "dpa:binary:encode",
        "space",
        &[("delimiter", "space")],
        "4869",
        "3031303031303030203031313031303031",
    ),
    (
        "dpa:binary:decode",
        "default",
        &[],
        "30303030303030303130313030313031",
        "00a5",
    ),
    (
        "dpa:binary:decode",
        "space-ignore",
        &[("delimiter", "space"), ("ignore_non_alphabet", "true")],
        "303130303130303021203031313031303031",
        "4869",
    ),
    (
        "dpa:octal:encode",
        "default",
        &[],
        "00ff41",
        "303030333737313031",
    ),
    (
        "dpa:octal:encode",
        "space",
        &[("delimiter", "space")],
        "4869",
        "31313020313531",
    ),
    (
        "dpa:octal:decode",
        "default",
        &[],
        "303030333737313031",
        "00ff41",
    ),
    (
        "dpa:decimal:encode",
        "default",
        &[],
        "00ff41",
        "3020323535203635",
    ),
    (
        "dpa:decimal:encode",
        "comma",
        &[("delimiter", "comma")],
        "4869",
        "37322c313035",
    ),
    (
        "dpa:decimal:decode",
        "default",
        &[],
        "3020323535203635",
        "00ff41",
    ),
    (
        "dpa:decimal:decode",
        "comma",
        &[("delimiter", "comma")],
        "37322c313035",
        "4869",
    ),
    (
        "dpa:charcode:encode",
        "unicode",
        &[],
        "41e4b8adf09f9880",
        "363520323030313320313238353132",
    ),
    (
        "dpa:charcode:encode",
        "hex",
        &[("base", "hex"), ("delimiter", "comma")],
        "41e4b8ad",
        "307834312c307834453244",
    ),
    (
        "dpa:charcode:decode",
        "unicode",
        &[],
        "363520323030313320313238353132",
        "41e4b8adf09f9880",
    ),
    (
        "dpa:charcode:decode",
        "hex-auto",
        &[],
        "3078343120307834653264",
        "41e4b8ad",
    ),
    (
        "dpa:html:encode",
        "auto",
        &[],
        "3c6120687265663d2278223e54264327733c2f613e",
        "266c743b6120687265663d2671756f743b782671756f743b2667743b5426616d703b43262333393b73266c743b2f612667743b",
    ),
    (
        "dpa:html:encode",
        "numeric",
        &[("format", "numeric")],
        "3c613e",
        "262336303b61262336323b",
    ),
    (
        "dpa:html:encode",
        "hex-encode-all",
        &[("format", "hex"), ("encode_all", "true")],
        "c3a926",
        "26237845393b26237832363b",
    ),
    (
        "dpa:html:decode",
        "both",
        &[],
        "266c743b26616d703b262336353b26237834323b266561637574653b",
        "3c264142c3a9",
    ),
    (
        "dpa:html:decode",
        "numeric-only",
        &[("mode", "numeric")],
        "26616d703b262336353b",
        "26616d703b41",
    ),
    (
        "dpa:qp:encode",
        "space-utf8",
        &[],
        "6120623dc3a9",
        "6120623d33443d43333d4139",
    ),
    (
        "dpa:qp:encode",
        "header",
        &[("header_mode", "true")],
        "48656c6c6f20776f726c6421203d",
        "48656c6c6f5f776f726c64215f3d3344",
    ),
    (
        "dpa:qp:encode",
        "encode-all-wrap",
        &[("encode_all", "true"), ("wrap", "10")],
        "48656c6c6f20576f726c64",
        "3d34383d36353d36433d0d0a3d36433d36463d32303d0d0a3d35373d36463d37323d0d0a3d36433d3634",
    ),
    (
        "dpa:qp:decode",
        "both",
        &[],
        "6120623d33443d43333d41393d0d0a6e657874",
        "6120623dc3a96e657874",
    ),
    (
        "dpa:qp:decode",
        "header-mode",
        &[("header_mode", "true")],
        "3d3f5554462d383f513f4361663d43333d41393f3d203d3f5554462d383f423f354c6974357061483f3d",
        "436166c3a920e4b8ade69687",
    ),
    (
        "dpa:punycode:encode",
        "idn",
        &[],
        "e4b8ade69687",
        "66697132323863",
    ),
    (
        "dpa:punycode:encode",
        "prefix-ascii",
        &[("use_prefix", "true")],
        "6dc3bc6e6368656e",
        "786e2d2d6d6e6368656e2d337961",
    ),
    (
        "dpa:punycode:decode",
        "idn",
        &[],
        "66697132323863",
        "e4b8ade69687",
    ),
    (
        "dpa:punycode:decode",
        "prefix",
        &[("use_prefix", "true")],
        "786e2d2d6d6e6368656e2d337961",
        "6dc3bc6e6368656e",
    ),
    (
        "dpa:utf16:encode",
        "le-nobom",
        &[],
        "4869e4b8ad",
        "480069002d4e",
    ),
    (
        "dpa:utf16:encode",
        "be-bom",
        &[("endian", "be"), ("bom", "true")],
        "4869",
        "feff00480069",
    ),
    (
        "dpa:utf16:decode",
        "le-nobom",
        &[],
        "480069002d4e",
        "4869e4b8ad",
    ),
    ("dpa:utf16:decode", "be-bom", &[], "feff00480069", "4869"),
    (
        "dpa:hexdump:encode",
        "default16",
        &[],
        "000102030405060708090a0b0c0d0e0f1011121348692100ff",
        "30303030303030302020303020303120303220303320303420303520303620303720203038203039203061203062203063203064203065203066207c2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e7c0a30303030303031302020313020313120313220313320343820363920323120303020206666202020202020202020202020202020202020202020207c2e2e2e2e4869212e2e7c0a",
    ),
    (
        "dpa:hexdump:encode",
        "bpl8",
        &[("bytes_per_line", "8")],
        "48656c6c6f2c2068657864756d7021",
        "30303030303030302020343820363520366320366320203666203263203230203638207c48656c6c6f2c20687c0a30303030303030382020363520373820363420373520203664203730203231202020207c657864756d70217c0a",
    ),
    (
        "dpa:hexdump:decode",
        "space",
        &[("delimiter", "space")],
        "30303030303030302020303020303120303220303320303420303520303620303720203038203039203061203062203063203064203065203066207c2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e7c0a30303030303031302020313020313120313220313320343820363920323120303020206666202020202020202020202020202020202020202020207c2e2e2e2e4869212e2e7c0a",
        "000102030405060708090a0b0c0d0e0f1011121348692100ff",
    ),
    (
        "dpa:hexdump:decode",
        "comma",
        &[("delimiter", "comma")],
        "307834382c20307836392c2030783030",
        "486900",
    ),
    (
        "dpa:hexdump:decode",
        "none",
        &[("delimiter", "none")],
        "3438363930306666",
        "486900ff",
    ),
    (
        "dpa:ebcdic:encode",
        "hello",
        &[],
        "48656c6c6f2c20576f726c6421",
        "c8859393966b40e6969993845a",
    ),
    (
        "dpa:ebcdic:decode",
        "hello",
        &[],
        "c8859393966b40e6969993845a",
        "48656c6c6f2c20576f726c6421",
    ),
    (
        "dpa:ebcdic:decode",
        "digits-punct",
        &[],
        "f0f940c1e94b6b",
        "303920415a2e2c",
    ),
    (
        "dpa:yaml:to-json",
        "basic",
        &[],
        "6e616d653a20416c6963650a6167653a2033300a736b696c6c733a0a20202d20727573740a20202d2063727970746f0a",
        "7b226e616d65223a22416c696365222c22616765223a33302c22736b696c6c73223a5b2272757374222c2263727970746f225d7d",
    ),
    (
        "dpa:xml:to-json",
        "attrs-repeated",
        &[],
        "3c726f6f743e3c6974656d2069643d2231223e6f6e653c2f6974656d3e3c6974656d2069643d2232223e74776f3c2f6974656d3e3c656d7074792f3e3c2f726f6f743e",
        "7b22726f6f74223a7b226974656d223a5b7b22406964223a2231222c222374657874223a226f6e65227d2c7b22406964223a2232222c222374657874223a2274776f227d5d2c22656d707479223a7b7d7d7d",
    ),
    (
        "dpa:json:to-xml",
        "single-root",
        &[],
        "7b22726f6f74223a7b226974656d223a5b7b22406964223a2231222c222374657874223a226f6e65227d2c7b22406964223a2232222c222374657874223a2274776f227d5d7d7d",
        "3c726f6f743e3c6974656d2069643d2231223e6f6e653c2f6974656d3e3c6974656d2069643d2232223e74776f3c2f6974656d3e3c2f726f6f743e",
    ),
    (
        "dpa:json:to-xml",
        "escape",
        &[],
        "7b226d7367223a7b224061223a2278265c2279222c222374657874223a2231203c203220262033203e2032227d7d",
        "3c6d736720613d227826616d703b2671756f743b79223e3120266c743b20322026616d703b2033202667743b20323c2f6d73673e",
    ),
    (
        "dpa:csv:to-json",
        "dict",
        &[],
        "6e616d652c6167650a416c6963652c33300a426f622c32350a",
        "5b7b226e616d65223a22416c696365222c22616765223a223330227d2c7b226e616d65223a22426f62222c22616765223a223235227d5d",
    ),
    (
        "dpa:csv:to-json",
        "array-semicolon",
        &[("format", "array"), ("delimiter", ";")],
        "613b620a313b74776f0a",
        "5b5b2261222c2262225d2c5b2231222c2274776f225d5d",
    ),
    (
        "dpa:json:to-csv",
        "basic",
        &[],
        "5b7b226e616d65223a22416c696365222c22616765223a33307d2c7b226e616d65223a22426f62222c2263697479223a2258227d5d",
        "6e616d652c6167652c636974790a416c6963652c33302c0a426f622c2c580a",
    ),
    (
        "dpa:json:to-csv",
        "flatten-lf",
        &[("flatten", "true"), ("row_delimiter", "lf")],
        "5b7b2261223a7b2262223a312c2263223a5b322c335d7d2c2264223a2278227d5d",
        "612e622c612e632e302c612e632e312c640a312c322c332c780a",
    ),
    (
        "dpa:pem",
        "decode",
        &[],
        "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d414d434151553d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a",
        "3003020105",
    ),
    (
        "dpa:pem",
        "encode",
        &[("action", "encode"), ("label", "CERTIFICATE")],
        "3003020105",
        "2d2d2d2d2d424547494e2043455254494649434154452d2d2d2d2d0a4d414d434151553d0a2d2d2d2d2d454e442043455254494649434154452d2d2d2d2d0a",
    ),
    (
        "dpa:pkcs1:to:pkcs8",
        "private",
        &[],
        "2d2d2d2d2d424547494e205253412050524956415445204b45592d2d2d2d2d0a4d4949457051494241414b43415145416e784247444544733867416a536a75437476596b756543394f493039454a53474769776349656e4a536458796a5747720a735552506c42546c7341703543772f616a61735a726546445778366a78616a7444667a6330433566646f4d754c467566444c535a334b656e2f797958335162450a554d62646c55477a747143447a566f2b6857543246566e7a763773735a43426c6971367a6273552f4646796241396e6e6c5133696c6675723835636f792b58730a6b306174634d73336557564755756b6e47564a6d472f6a315639646b354d4e5647756e364e7462567670453234542f435535452b3446703063656e49563379790a73334b576532694565755474366246782f7061774755345237596f53554461476e6a706e6d2b4c376350426b3448634c2f2f506c65534551686a556c626866300a68616632686a36583750424f4a7754516d617966432b364d6c50374c56634c577732784a4351494441514142416f494241446f5355476950325a472b6743504e0a567a73683453576c695a2b59585064744b6770724754672b614a6b577a593956586341426e7759436e52716f73436c634e392f703342327874497754517870610a516e574e59445a322f36342b5655436e6b496b73644648744f62573947354a37736e65464b776566625a4f61785a50577779576a5276356a6b557870387470350a51326b65762b364d66367559355a564233447a38545547526d4f54387371706567474148565468587348554149774e35367845416663697946766643704e5a430a30466d4272526866465046542f437969544e534c41316b443866785939664c54486f4265684f504544624e525747384d33615652344938637a6b5250457177500a7833542b4371536277466757704a5646647445787471592f796d78587848314e4e61486e585a6d692b396538526661336e6767666e4f774332485a363472484d0a684e56387a384d43675945413176416d754b5551746e344957486f6c5a51664f374e30374e4179535334594165522b627169536d4a475841466c75684f4857680a61675568316e313565686a7465506b6f696362536d726668524f2b42594e717455734a617731737a5a726836786f4c347a7051664e6a327a39444f4979474a770a49724c6d69656b31694433677877324270625047374e31466c517777426c76636673706b55555376495033384e6d54494b346755324638436759454176584f410a496562534539476535586b364f4574724e325558474b416e723074473437626f4d2f512f632b55676730694b3857696141466b583734714c4f4e4747706f6e2f0a6258524e346b6b4f7a33624652436a4147536678506e686e647872713271486a4d35553749524f5078305a6e4d544d456f774a6c684738325a37656d574274500a77453162473463774e7861394f2f796932345a656e6651455132305452574f5a6c4b374439356343675945417434615247594a6746654c686a324b6b67584b380a58675738346f4746665255725845442f387253655a462b354e35332f75437a417162302b476c3544466c306f6a2b33336a6b55465750522f5668524858594c370a456270414d36537737426e4451374e626256434f6f67726e6d444655727631576b466f2f665378792b4355567841456c58573533415a4d694d64555a514b53350a546b3355674976734758696c4858444b646c6b5971334d4367594541746730456877396f746e544d4456565746667962566773466937747a4279622b5178706a0a766e457166484d6b73434f4971507a4d61434d314e68486251556c4f37454256764e647a644579694e386935505973764e623146504c4f314d53596a6f7437490a46717944756f4179764e71786c50796971775a4669574c5a5641654e694d4d4e2b7777617a6251324a2b6e7042486a3841706e3332433942335930325a4971570a62654d5847356343675945416854564a4f3233766c324170465969514e4b784d3936424336532b666b383664706a62386e53534f74694c5451667436625256430a6b7a3239503046714b724d36666847713867785047476e67794b31394a6573432b57726f686568317478694a6346762b4c72676b3436796469752f78494776680a664e386a324733694b31396e66584f574a6b5338396d7034724875576c56714952693134355a4554476832795770752f4d444872704e593d0a2d2d2d2d2d454e44205253412050524956415445204b45592d2d2d2d2d0a",
        "2d2d2d2d2d424547494e2050524956415445204b45592d2d2d2d2d0a4d494945767749424144414e42676b71686b6947397730424151454641415343424b6b776767536c41674541416f4942415143664545594d514f7a7941434e4b0a4f344b3239695335344c30346a5430516c4959614c42776836636c4a31664b4e5961757852452b55464f5777436e6b4c4439714e71786d7434554e62487150460a714f304e2f4e7a514c6c3932677934735735384d744a6e637036662f4c4a6664427352517874325651624f326f49504e576a36465a50595657664f2f7579786b0a4947574b72724e7578543855584a73443265655644654b562b36767a6c796a4c3565795452713177797a64355a555a533653635a556d59622b5056583132546b0a7731556136666f323174572b6b54626850384a546b543767576e527836636858664c4b7a63705a3761495236354f33707358482b6c72415a5468487469684a510a4e6f61654f6d656234767477384754676477762f382b5635495243474e535675462f5346702f6147507066733845346e424e435a724a384c376f79552f7374560a7774624462456b4a41674d4241414543676745414f684a5161492f5a6b623641493831584f7948684a61574a6e35686339323071436d735a4f44356f6d52624e0a6a3156647741476642674b64477169774b567733332b6e63486247306a424e44476c7043645931674e6e622f726a3556514b65516953783055653035746230620a6b6e757964345572423539746b3572466b3962444a614e472f6d4f5254476e79326e6c446152362f376f782f71356a6c6c5548635050784e515a4759355079790a716c3641594164564f4665776451416a41336e7245514239794c495739384b6b316b4c515759477447463855385650384c4b4a4d31497344575150782f466a310a38744d65674636453438514e7331465962777a64705648676a787a4f5245385372412f486450344b704a76415742616b6c55563230544732706a2f4b624666450a665530316f6564646d614c37313778463972656543422b6337414c59646e72697363794531587a5077774b42675144573843613470524332666768596569566c0a4238377333547330444a4a4c68674235483575714a4b596b5a63415757364534646146714253485766586c36474f31342b53694a78744b61742b4645373446670a32713153776c7244577a4e6d7548724767766a4f6c423832506250304d346a49596e41697375614a36545749506544484459476c7338627333555756444441470a5739782b796d5252524b38672f6677325a4d67726942545958774b42675143396334416835744954305a376c65546f34533273335a5263596f4365765330626a0a7475677a3944397a3553434453497278614a6f4157526676696f73343059616d696639746445336953513750647356454b4d415a4a2f452b65476433477572610a6f654d7a6c54736845342f48526d63784d77536a416d5745627a5a6e74365a5947302f4154567362687a4133467230372f4b4c62686c36643941524462524e460a59356d55727350336c774b42675143336870455a676d415634754750597153426372786542627a69675956394653746351502f79744a356b58376b336e662b340a4c4d437076543461586b4d57585369503766654f52515659394839574645646467767352756b417a704c447347634e447331747455493669437565594d5653750a2f566151576a39394c484c344a52584541535664626e63426b79497831526c41704c6c4f54645341692b775a654b5564634d70325752697263774b42675143320a4451534844326932644d774e565659562f4a74574377574c75334d484a763544476d4f2b63537038637953774934696f2f4d786f497a553245647442535537730a5146573831334e30544b4933794c6b396979383176555538733755784a694f693373675772494f3667444b38327247552f4b4b72426b574a59746c55423432490a777733374442724e7444596e36656b45655077436d6666594c3048646a545a6b69705a74347863626c774b42675143464e556b3762652b5859436b56694a41300a72457a336f454c704c352b547a70326d4e7679644a49363249744e422b33707446554b545062302f51576f71737a702b4561727944453859616544497258306c0a36774c35617569463648573347496c77572f34757543546a724a324b372f4567612b46383379505962654972583264396335596d524c7a32616e6973653561560a576f68474c586a6c6b524d6148624a616d3738774d65756b31673d3d0a2d2d2d2d2d454e442050524956415445204b45592d2d2d2d2d0a",
    ),
    (
        "dpa:pkcs1:to:pkcs8",
        "public",
        &[],
        "2d2d2d2d2d424547494e20525341205055424c4943204b45592d2d2d2d2d0a4d49494243674b43415145416e784247444544733867416a536a75437476596b756543394f493039454a53474769776349656e4a536458796a574772735552500a6c42546c7341703543772f616a61735a726546445778366a78616a7444667a6330433566646f4d754c467566444c535a334b656e2f79795833516245554d62640a6c55477a747143447a566f2b6857543246566e7a763773735a43426c6971367a6273552f4646796241396e6e6c5133696c6675723835636f792b58736b3061740a634d73336557564755756b6e47564a6d472f6a315639646b354d4e5647756e364e7462567670453234542f435535452b3446703063656e495633797973334b570a6532694565755474366246782f7061774755345237596f53554461476e6a706e6d2b4c376350426b3448634c2f2f506c65534551686a556c62686630686166320a686a36583750424f4a7754516d617966432b364d6c50374c56634c577732784a43514944415141420a2d2d2d2d2d454e4420525341205055424c4943204b45592d2d2d2d2d0a",
        "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d494942496a414e42676b71686b6947397730424151454641414f43415138414d49494243674b43415145416e784247444544733867416a536a75437476596b0a756543394f493039454a53474769776349656e4a536458796a574772735552506c42546c7341703543772f616a61735a726546445778366a78616a7444667a630a30433566646f4d754c467566444c535a334b656e2f79795833516245554d62646c55477a747143447a566f2b6857543246566e7a763773735a43426c6971367a0a6273552f4646796241396e6e6c5133696c6675723835636f792b58736b306174634d73336557564755756b6e47564a6d472f6a315639646b354d4e5647756e360a4e7462567670453234542f435535452b3446703063656e495633797973334b576532694565755474366246782f7061774755345237596f53554461476e6a706e0a6d2b4c376350426b3448634c2f2f506c65534551686a556c6268663068616632686a36583750424f4a7754516d617966432b364d6c50374c56634c577732784a0a43514944415141420a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a",
    ),
    (
        "dpa:pkcs8:to:pkcs1",
        "private",
        &[],
        "2d2d2d2d2d424547494e2050524956415445204b45592d2d2d2d2d0a4d494945767749424144414e42676b71686b6947397730424151454641415343424b6b776767536c41674541416f4942415143664545594d514f7a7941434e4b0a4f344b3239695335344c30346a5430516c4959614c42776836636c4a31664b4e5961757852452b55464f5777436e6b4c4439714e71786d7434554e62487150460a714f304e2f4e7a514c6c3932677934735735384d744a6e637036662f4c4a6664427352517874325651624f326f49504e576a36465a50595657664f2f7579786b0a4947574b72724e7578543855584a73443265655644654b562b36767a6c796a4c3565795452713177797a64355a555a533653635a556d59622b5056583132546b0a7731556136666f323174572b6b54626850384a546b543767576e527836636858664c4b7a63705a3761495236354f33707358482b6c72415a5468487469684a510a4e6f61654f6d656234767477384754676477762f382b5635495243474e535675462f5346702f6147507066733845346e424e435a724a384c376f79552f7374560a7774624462456b4a41674d4241414543676745414f684a5161492f5a6b623641493831584f7948684a61574a6e35686339323071436d735a4f44356f6d52624e0a6a3156647741476642674b64477169774b567733332b6e63486247306a424e44476c7043645931674e6e622f726a3556514b65516953783055653035746230620a6b6e757964345572423539746b3572466b3962444a614e472f6d4f5254476e79326e6c446152362f376f782f71356a6c6c5548635050784e515a4759355079790a716c3641594164564f4665776451416a41336e7245514239794c495739384b6b316b4c515759477447463855385650384c4b4a4d31497344575150782f466a310a38744d65674636453438514e7331465962777a64705648676a787a4f5245385372412f486450344b704a76415742616b6c55563230544732706a2f4b624666450a665530316f6564646d614c37313778463972656543422b6337414c59646e72697363794531587a5077774b42675144573843613470524332666768596569566c0a4238377333547330444a4a4c68674235483575714a4b596b5a63415757364534646146714253485766586c36474f31342b53694a78744b61742b4645373446670a32713153776c7244577a4e6d7548724767766a4f6c423832506250304d346a49596e41697375614a36545749506544484459476c7338627333555756444441470a5739782b796d5252524b38672f6677325a4d67726942545958774b42675143396334416835744954305a376c65546f34533273335a5263596f4365765330626a0a7475677a3944397a3553434453497278614a6f4157526676696f73343059616d696639746445336953513750647356454b4d415a4a2f452b65476433477572610a6f654d7a6c54736845342f48526d63784d77536a416d5745627a5a6e74365a5947302f4154567362687a4133467230372f4b4c62686c36643941524462524e460a59356d55727350336c774b42675143336870455a676d415634754750597153426372786542627a69675956394653746351502f79744a356b58376b336e662b340a4c4d437076543461586b4d57585369503766654f52515659394839574645646467767352756b417a704c447347634e447331747455493669437565594d5653750a2f566151576a39394c484c344a52584541535664626e63426b79497831526c41704c6c4f54645341692b775a654b5564634d70325752697263774b42675143320a4451534844326932644d774e565659562f4a74574377574c75334d484a763544476d4f2b63537038637953774934696f2f4d786f497a553245647442535537730a5146573831334e30544b4933794c6b396979383176555538733755784a694f693373675772494f3667444b38327247552f4b4b72426b574a59746c55423432490a777733374442724e7444596e36656b45655077436d6666594c3048646a545a6b69705a74347863626c774b42675143464e556b3762652b5859436b56694a41300a72457a336f454c704c352b547a70326d4e7679644a49363249744e422b33707446554b545062302f51576f71737a702b4561727944453859616544497258306c0a36774c35617569463648573347496c77572f34757543546a724a324b372f4567612b46383379505962654972583264396335596d524c7a32616e6973653561560a576f68474c586a6c6b524d6148624a616d3738774d65756b31673d3d0a2d2d2d2d2d454e442050524956415445204b45592d2d2d2d2d0a",
        "2d2d2d2d2d424547494e205253412050524956415445204b45592d2d2d2d2d0a4d4949457051494241414b43415145416e784247444544733867416a536a75437476596b756543394f493039454a53474769776349656e4a536458796a5747720a735552506c42546c7341703543772f616a61735a726546445778366a78616a7444667a6330433566646f4d754c467566444c535a334b656e2f797958335162450a554d62646c55477a747143447a566f2b6857543246566e7a763773735a43426c6971367a6273552f4646796241396e6e6c5133696c6675723835636f792b58730a6b306174634d73336557564755756b6e47564a6d472f6a315639646b354d4e5647756e364e7462567670453234542f435535452b3446703063656e49563379790a73334b576532694565755474366246782f7061774755345237596f53554461476e6a706e6d2b4c376350426b3448634c2f2f506c65534551686a556c626866300a68616632686a36583750424f4a7754516d617966432b364d6c50374c56634c577732784a4351494441514142416f494241446f5355476950325a472b6743504e0a567a73683453576c695a2b59585064744b6770724754672b614a6b577a593956586341426e7759436e52716f73436c634e392f703342327874497754517870610a516e574e59445a322f36342b5655436e6b496b73644648744f62573947354a37736e65464b776566625a4f61785a50577779576a5276356a6b557870387470350a51326b65762b364d66367559355a564233447a38545547526d4f54387371706567474148565468587348554149774e35367845416663697946766643704e5a430a30466d4272526866465046542f437969544e534c41316b443866785939664c54486f4265684f504544624e525747384d33615652344938637a6b5250457177500a7833542b4371536277466757704a5646647445787471592f796d78587848314e4e61486e585a6d692b396538526661336e6767666e4f774332485a363472484d0a684e56387a384d43675945413176416d754b5551746e344957486f6c5a51664f374e30374e4179535334594165522b627169536d4a475841466c75684f4857680a61675568316e313565686a7465506b6f696362536d726668524f2b42594e717455734a617731737a5a726836786f4c347a7051664e6a327a39444f4979474a770a49724c6d69656b31694433677877324270625047374e31466c517777426c76636673706b55555376495033384e6d54494b346755324638436759454176584f410a496562534539476535586b364f4574724e325558474b416e723074473437626f4d2f512f632b55676730694b3857696141466b583734714c4f4e4747706f6e2f0a6258524e346b6b4f7a33624652436a4147536678506e686e647872713271486a4d35553749524f5078305a6e4d544d456f774a6c684738325a37656d574274500a77453162473463774e7861394f2f796932345a656e6651455132305452574f5a6c4b374439356343675945417434615247594a6746654c686a324b6b67584b380a58675738346f4746665255725845442f387253655a462b354e35332f75437a417162302b476c3544466c306f6a2b33336a6b55465750522f5668524858594c370a456270414d36537737426e4451374e626256434f6f67726e6d444655727631576b466f2f665378792b4355567841456c58573533415a4d694d64555a514b53350a546b3355674976734758696c4858444b646c6b5971334d4367594541746730456877396f746e544d4456565746667962566773466937747a4279622b5178706a0a766e457166484d6b73434f4971507a4d61434d314e68486251556c4f37454256764e647a644579694e386935505973764e623146504c4f314d53596a6f7437490a46717944756f4179764e71786c50796971775a4669574c5a5641654e694d4d4e2b7777617a6251324a2b6e7042486a3841706e3332433942335930325a4971570a62654d5847356343675945416854564a4f3233766c324170465969514e4b784d3936424336532b666b383664706a62386e53534f74694c5451667436625256430a6b7a3239503046714b724d36666847713867785047476e67794b31394a6573432b57726f686568317478694a6346762b4c72676b3436796469752f78494776680a664e386a324733694b31396e66584f574a6b5338396d7034724875576c56714952693134355a4554476832795770752f4d444872704e593d0a2d2d2d2d2d454e44205253412050524956415445204b45592d2d2d2d2d0a",
    ),
    (
        "dpa:pkcs8:to:pkcs1",
        "public",
        &[],
        "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d494942496a414e42676b71686b6947397730424151454641414f43415138414d49494243674b43415145416e784247444544733867416a536a75437476596b0a756543394f493039454a53474769776349656e4a536458796a574772735552506c42546c7341703543772f616a61735a726546445778366a78616a7444667a630a30433566646f4d754c467566444c535a334b656e2f79795833516245554d62646c55477a747143447a566f2b6857543246566e7a763773735a43426c6971367a0a6273552f4646796241396e6e6c5133696c6675723835636f792b58736b306174634d73336557564755756b6e47564a6d472f6a315639646b354d4e5647756e360a4e7462567670453234542f435535452b3446703063656e495633797973334b576532694565755474366246782f7061774755345237596f53554461476e6a706e0a6d2b4c376350426b3448634c2f2f506c65534551686a556c6268663068616632686a36583750424f4a7754516d617966432b364d6c50374c56634c577732784a0a43514944415141420a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a",
        "2d2d2d2d2d424547494e20525341205055424c4943204b45592d2d2d2d2d0a4d49494243674b43415145416e784247444544733867416a536a75437476596b756543394f493039454a53474769776349656e4a536458796a574772735552500a6c42546c7341703543772f616a61735a726546445778366a78616a7444667a6330433566646f4d754c467566444c535a334b656e2f79795833516245554d62640a6c55477a747143447a566f2b6857543246566e7a763773735a43426c6971367a6273552f4646796241396e6e6c5133696c6675723835636f792b58736b3061740a634d73336557564755756b6e47564a6d472f6a315639646b354d4e5647756e364e7462567670453234542f435535452b3446703063656e495633797973334b570a6532694565755474366246782f7061774755345237596f53554461476e6a706e6d2b4c376350426b3448634c2f2f506c65534551686a556c62686630686166320a686a36583750424f4a7754516d617966432b364d6c50374c56634c577732784a43514944415141420a2d2d2d2d2d454e4420525341205055424c4943204b45592d2d2d2d2d0a",
    ),
    (
        "dpa:pem:to:jwk",
        "rsa-pkcs1",
        &[],
        "2d2d2d2d2d424547494e20525341205055424c4943204b45592d2d2d2d2d0a4d49494243674b43415145416e784247444544733867416a536a75437476596b756543394f493039454a53474769776349656e4a536458796a574772735552500a6c42546c7341703543772f616a61735a726546445778366a78616a7444667a6330433566646f4d754c467566444c535a334b656e2f79795833516245554d62640a6c55477a747143447a566f2b6857543246566e7a763773735a43426c6971367a6273552f4646796241396e6e6c5133696c6675723835636f792b58736b3061740a634d73336557564755756b6e47564a6d472f6a315639646b354d4e5647756e364e7462567670453234542f435535452b3446703063656e495633797973334b570a6532694565755474366246782f7061774755345237596f53554461476e6a706e6d2b4c376350426b3448634c2f2f506c65534551686a556c62686630686166320a686a36583750424f4a7754516d617966432b364d6c50374c56634c577732784a43514944415141420a2d2d2d2d2d454e4420525341205055424c4943204b45592d2d2d2d2d0a",
        "7b226b7479223a22525341222c226e223a226e784247444544733867416a536a75437476596b756543394f493039454a53474769776349656e4a536458796a574772735552506c42546c7341703543775f616a61735a726546445778366a78616a7444667a6330433566646f4d754c467566444c535a334b656e5f79795833516245554d62646c55477a747143447a566f2d6857543246566e7a763773735a43426c6971367a6273555f4646796241396e6e6c5133696c6675723835636f792d58736b306174634d73336557564755756b6e47564a6d475f6a315639646b354d4e5647756e364e7462567670453234545f435535452d3446703063656e495633797973334b576532694565755474366246785f7061774755345237596f53554461476e6a706e6d2d4c376350426b3448634c5f5f506c65534551686a556c6268663068616632686a36583750424f4a7754516d617966432d364d6c50374c56634c577732784a4351222c2265223a2241514142227d",
    ),
    (
        "dpa:pem:to:jwk",
        "rsa-spki",
        &[],
        "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d494942496a414e42676b71686b6947397730424151454641414f43415138414d49494243674b43415145416e784247444544733867416a536a75437476596b0a756543394f493039454a53474769776349656e4a536458796a574772735552506c42546c7341703543772f616a61735a726546445778366a78616a7444667a630a30433566646f4d754c467566444c535a334b656e2f79795833516245554d62646c55477a747143447a566f2b6857543246566e7a763773735a43426c6971367a0a6273552f4646796241396e6e6c5133696c6675723835636f792b58736b306174634d73336557564755756b6e47564a6d472f6a315639646b354d4e5647756e360a4e7462567670453234542f435535452b3446703063656e495633797973334b576532694565755474366246782f7061774755345237596f53554461476e6a706e0a6d2b4c376350426b3448634c2f2f506c65534551686a556c6268663068616632686a36583750424f4a7754516d617966432b364d6c50374c56634c577732784a0a43514944415141420a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a",
        "7b226b7479223a22525341222c226e223a226e784247444544733867416a536a75437476596b756543394f493039454a53474769776349656e4a536458796a574772735552506c42546c7341703543775f616a61735a726546445778366a78616a7444667a6330433566646f4d754c467566444c535a334b656e5f79795833516245554d62646c55477a747143447a566f2d6857543246566e7a763773735a43426c6971367a6273555f4646796241396e6e6c5133696c6675723835636f792d58736b306174634d73336557564755756b6e47564a6d475f6a315639646b354d4e5647756e364e7462567670453234545f435535452d3446703063656e495633797973334b576532694565755474366246785f7061774755345237596f53554461476e6a706e6d2d4c376350426b3448634c5f5f506c65534551686a556c6268663068616632686a36583750424f4a7754516d617966432d364d6c50374c56634c577732784a4351222c2265223a2241514142227d",
    ),
    (
        "dpa:jwk:to:pem",
        "rsa",
        &[],
        "7b226b7479223a22525341222c226e223a226e784247444544733867416a536a75437476596b756543394f493039454a53474769776349656e4a536458796a574772735552506c42546c7341703543775f616a61735a726546445778366a78616a7444667a6330433566646f4d754c467566444c535a334b656e5f79795833516245554d62646c55477a747143447a566f2d6857543246566e7a763773735a43426c6971367a6273555f4646796241396e6e6c5133696c6675723835636f792d58736b306174634d73336557564755756b6e47564a6d475f6a315639646b354d4e5647756e364e7462567670453234545f435535452d3446703063656e495633797973334b576532694565755474366246785f7061774755345237596f53554461476e6a706e6d2d4c376350426b3448634c5f5f506c65534551686a556c6268663068616632686a36583750424f4a7754516d617966432d364d6c50374c56634c577732784a4351222c2265223a2241514142227d",
        "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d494942496a414e42676b71686b6947397730424151454641414f43415138414d49494243674b43415145416e784247444544733867416a536a75437476596b0a756543394f493039454a53474769776349656e4a536458796a574772735552506c42546c7341703543772f616a61735a726546445778366a78616a7444667a630a30433566646f4d754c467566444c535a334b656e2f79795833516245554d62646c55477a747143447a566f2b6857543246566e7a763773735a43426c6971367a0a6273552f4646796241396e6e6c5133696c6675723835636f792b58736b306174634d73336557564755756b6e47564a6d472f6a315639646b354d4e5647756e360a4e7462567670453234542f435535452b3446703063656e495633797973334b576532694565755474366246782f7061774755345237596f53554461476e6a706e0a6d2b4c376350426b3448634c2f2f506c65534551686a556c6268663068616632686a36583750424f4a7754516d617966432b364d6c50374c56634c577732784a0a43514944415141420a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a",
    ),
    (
        "dpa:pem:to:jwk",
        "ec-p256",
        &[],
        "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0d0a4d466b77457759484b6f5a497a6a3043415159494b6f5a497a6a304441516344516741453841373861376868574141576337462b36744f6f722f5647782f716e0d0a3555316e4433394d796a544354515350416a592b695933456c4d6b2f4159783675637846566b51436e556235756832666b634d3376364f4a50773d3d0d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0d0a",
        "7b226b7479223a224543222c22637276223a22502d323536222c2278223a223841373861376868574141576337462d36744f6f725f5647785f716e3555316e4433394d796a5443545151222c2279223a226a774932506f6d4e784a544a5077474d65726e4d52565a45417031472d626f646e3548444e372d6a695438227d",
    ),
    (
        "dpa:jwk:to:pem",
        "ec-p256",
        &[],
        "7b226b7479223a224543222c22637276223a22502d323536222c2278223a223841373861376868574141576337462d36744f6f725f5647785f716e3555316e4433394d796a5443545151222c2279223a226a774932506f6d4e784a544a5077474d65726e4d52565a45417031472d626f646e3548444e372d6a695438227d",
        "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d466b77457759484b6f5a497a6a3043415159494b6f5a497a6a304441516344516741453841373861376868574141576337462b36744f6f722f5647782f716e0a3555316e4433394d796a544354515350416a592b695933456c4d6b2f4159783675637846566b51436e556235756832666b634d3376364f4a50773d3d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a",
    ),
    (
        "dpa:pubkey:extract",
        "cert-pem",
        &[],
        "2d2d2d2d2d424547494e2043455254494649434154452d2d2d2d2d0a4d4949426f444343415565674177494241674955526d6d62737069302b396b49376b4d424238366e3338303346574d77436759494b6f45637a315542673355770a4a6a45574d425147413155454177774e553030794946526c63335167513256796444454d4d416f4741315545436777445a4842684d423458445449324d5441780a4e6a45304d5459774f466f5844544d324d5441784d7a45304d5459774f466f774a6a45574d425147413155454177774e553030794946526c63335167513256790a6444454d4d416f4741315545436777445a4842684d466b77457759484b6f5a497a6a3043415159494b6f45637a31554267693044516741453434626f36784a490a66435a2f59754b787134452b324c68455361665362612f653763574b5a4131306c5378766133494d3168396f454f70453267434e57706651386b3933356f67750a64697244364a2b745133305541714e544d464577485159445652304f42425945464e6f6d4748353032355049572b37356f625676626e746c586d69374d4238470a41315564497751594d426141464e6f6d4748353032355049572b37356f625676626e746c586d69374d41384741315564457745422f7751464d414d42416638770a436759494b6f45637a315542673355445277417752414967426c364238474d5453343436565a4b73794338525745755a6e356b4c3763786f4d546a503361615a0a7468344349424b774e6f7335585a77734c686546494c6a7a74556a3332762b46757068784b44734e656a7a514854694a0a2d2d2d2d2d454e442043455254494649434154452d2d2d2d2d0a",
        "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0d0a4d466b77457759484b6f5a497a6a3043415159494b6f45637a31554267693044516741453434626f36784a4966435a2f59754b787134452b324c6845536166530d0a62612f653763574b5a4131306c5378766133494d3168396f454f70453267434e57706651386b3933356f677564697244364a2b745133305541673d3d0d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0d0a",
    ),
    (
        "dpa:pubkey:extract",
        "cert-der",
        &[],
        "308201a030820147a003020102021446699bb298b4fbd908ee430107cea7dfcd371563300a06082a811ccf5501837530263116301406035504030c0d534d3220546573742043657274310c300a060355040a0c03647061301e170d3236313031363134313630385a170d3336313031333134313630385a30263116301406035504030c0d534d3220546573742043657274310c300a060355040a0c036470613059301306072a8648ce3d020106082a811ccf5501822d03420004e386e8eb12487c267f62e2b1ab813ed8b84449a7d26dafdeedc58a640d74952c6f6b720cd61f6810ea44da008d5a97d0f24f77e6882e762ac3e89fad437d1402a3533051301d0603551d0e04160414da26187e74db93c85beef9a1b56f6e7b655e68bb301f0603551d23041830168014da26187e74db93c85beef9a1b56f6e7b655e68bb300f0603551d130101ff040530030101ff300a06082a811ccf5501837503470030440220065e81f063134b8e3a5592acc82f11584b999f990bedcc683138cfdda699b61e022012b0368b395d9c2c2e178520b8f3b548f7daff85ba9871283b0d7a3cd01d3889",
        "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0d0a4d466b77457759484b6f5a497a6a3043415159494b6f45637a31554267693044516741453434626f36784a4966435a2f59754b787134452b324c6845536166530d0a62612f653763574b5a4131306c5378766133494d3168396f454f70453267434e57706651386b3933356f677564697244364a2b745133305541673d3d0d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0d0a",
    ),
    (
        "dpa:pubkey:extract",
        "csr-pem",
        &[],
        "2d2d2d2d2d424547494e20434552544946494341544520524551554553542d2d2d2d2d0a4d4949435a4443434155774341514177487a45644d42734741315545417777555a4842684c58526c633351755a586868625842735a53356a62323077676745690a4d4130474353714753496233445145424151554141344942447741776767454b416f4942415143664545594d514f7a7941434e4b4f344b3239695335344c30340a6a5430516c4959614c42776836636c4a31664b4e5961757852452b55464f5777436e6b4c4439714e71786d7434554e6248715046714f304e2f4e7a514c6c39320a677934735735384d744a6e637036662f4c4a6664427352517874325651624f326f49504e576a36465a50595657664f2f7579786b4947574b72724e75785438550a584a73443265655644654b562b36767a6c796a4c3565795452713177797a64355a555a533653635a556d59622b5056583132546b7731556136666f323174572b0a6b54626850384a546b543767576e527836636858664c4b7a63705a3761495236354f33707358482b6c72415a5468487469684a514e6f61654f6d6562347674770a384754676477762f382b5635495243474e535675462f5346702f6147507066733845346e424e435a724a384c376f79552f7374567774624462456b4a41674d420a414147674144414e42676b71686b6947397730424151734641414f4341514541555947703659763062714137714e557a743162595771384b7759506c473958750a6438654b6b306b714a5570716f36666d535a716e566f7a6e7447396750504662532f696b4467704a5076384b66392f794d74505749615553624850554d7464660a5938546c517a536b436c776757624f482f7455444b59634b652f516a6e76685470447736466b73624165667056674357344c3135305243326b4d634f2b62575a0a3431714539564e614765386568714538364b6468663137643659626446566768546d75636135436932762f7173465976494a56363675534644624c76517631520a52617948334e4c79483778644e6d4f7a6167386379536c3659527139656e502f4f5a7933646d3752505868424b59617a6d717566356b482f4b5333364f7756480a713868563261674672687a3137526c56476d73725137365a733873504a56474539304363534675672b464f434b52656a784e4e724b773d3d0a2d2d2d2d2d454e4420434552544946494341544520524551554553542d2d2d2d2d0a",
        "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0d0a4d494942496a414e42676b71686b6947397730424151454641414f43415138414d49494243674b43415145416e784247444544733867416a536a75437476596b0d0a756543394f493039454a53474769776349656e4a536458796a574772735552506c42546c7341703543772f616a61735a726546445778366a78616a7444667a630d0a30433566646f4d754c467566444c535a334b656e2f79795833516245554d62646c55477a747143447a566f2b6857543246566e7a763773735a43426c6971367a0d0a6273552f4646796241396e6e6c5133696c6675723835636f792b58736b306174634d73336557564755756b6e47564a6d472f6a315639646b354d4e5647756e360d0a4e7462567670453234542f435535452b3446703063656e495633797973334b576532694565755474366246782f7061774755345237596f53554461476e6a706e0d0a6d2b4c376350426b3448634c2f2f506c65534551686a556c6268663068616632686a36583750424f4a7754516d617966432b364d6c50374c56634c577732784a0d0a43514944415141420d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0d0a",
    ),
    (
        "dpa:sm2:pubkey:extract",
        "pkcs8-pem",
        &[],
        "2d2d2d2d2d424547494e2050524956415445204b45592d2d2d2d2d0a4d494748416745414d424d4742797147534d34394167454743437142484d39564159497442473077617749424151516753376a66554663694b5a5753792b31430a67374e556f542f31302f37724f675a677862337a794878566c4a6d6852414e4341415149313372675441484d544245454e6733597232747666664d304b4431380a476d7239566c4a416534652b3551464f4b6c66446242554e466a4a4e786d546a486d51794e5a594a784f65595236577859636a484e6b794b0a2d2d2d2d2d454e442050524956415445204b45592d2d2d2d2d0a",
        "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d466b77457759484b6f5a497a6a3043415159494b6f45637a3155426769304451674145434e6436344577427a4577524244594e324b39726233337a4e4367390a664270712f565a53514875487675554254697058773277564452597954635a6b3478356b4d6a57574363546e6d45656c73574849787a5a4d69673d3d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a",
    ),
    (
        "dpa:sm2:pubkey:extract",
        "sec1-der",
        &[],
        "307702010104204bb8df505722299592cbed4283b354a13ff5d3feeb3a0660c5bdf3c87c559499a00a06082a811ccf5501822da1440342000408d77ae04c01cc4c1104360dd8af6b6f7df334283d7c1a6afd5652407b87bee5014e2a57c36c150d16324dc664e31e6432359609c4e79847a5b161c8c7364c8a",
        "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0a4d466b77457759484b6f5a497a6a3043415159494b6f45637a3155426769304451674145434e6436344577427a4577524244594e324b39726233337a4e4367390a664270712f565a53514875487675554254697058773277564452597954635a6b3478356b4d6a57574363546e6d45656c73574849787a5a4d69673d3d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0a",
    ),
    (
        "dpa:json:to-yaml",
        "object",
        &[],
        "7b226e616d65223a22416c696365222c226e223a322c226f6b223a747275652c226974656d73223a5b2261222c2262225d7d",
        "6e616d653a20416c6963650a226e223a20320a6f6b3a20747275650a6974656d733a0a2d20610a2d20620a",
    ),
    (
        "dpa:json:to-yaml",
        "nested",
        &[],
        "7b226f75746572223a7b22696e6e6572223a5b312c322c7b2278223a6e756c6c7d5d7d2c22656d707479223a5b5d7d",
        "6f757465723a0a2020696e6e65723a0a20202d20310a20202d20320a20202d20783a206e756c6c0a656d7074793a205b5d0a",
    ),
    (
        "dpa:gzip:compress",
        "default",
        &[],
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
        "1f8b08000000000000ff4b29485448cecf2d284a2d2e5628492d2e5148492c4944108a005cf9667221000000",
    ),
    (
        "dpa:gzip:compress",
        "header-options",
        &[
            ("level", "1"),
            ("filename", "a.txt"),
            ("comment", "hi"),
            ("timestamp", "1700000000"),
            ("os", "3"),
            ("fhcrc", "true"),
        ],
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
        "1f8b081a00f153650003612e7478740068690073ee4b29485448cecf2d284a2d2e5628492d2e5148492c4944108a005cf9667221000000",
    ),
    (
        "dpa:gzip:decompress",
        "python-mtime0",
        &[],
        "1f8b080000000000000a4b29485448cecf2d284a2d2e5628492d2e5148492c4944108a005cf9667221000000",
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
    ),
    (
        "dpa:gzip:decompress",
        "python-level9",
        &[],
        "1f8b08007b00000002ff4b29485448cecf2d284a2d2e5628492d2e5148492c4944108a005cf9667221000000",
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
    ),
    (
        "dpa:zlib:compress",
        "default",
        &[],
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
        "789c4b29485448cecf2d284a2d2e5628492d2e5148492c4944108a00d1910bf1",
    ),
    (
        "dpa:zlib:compress",
        "level0",
        &[("level", "0")],
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
        "7801012100deff64706120636f6d7072657373207465737420646174612064617461206461746121d1910bf1",
    ),
    (
        "dpa:zlib:decompress",
        "python",
        &[],
        "789c4b29485448cecf2d284a2d2e5628492d2e5148492c4944108a00d1910bf1",
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
    ),
    (
        "dpa:zlib:decompress",
        "python-level9",
        &[],
        "78da4b29485448cecf2d284a2d2e5628492d2e5148492c4944108a00d1910bf1",
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
    ),
    (
        "dpa:deflate:compress",
        "default",
        &[],
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
        "4b29485448cecf2d284a2d2e5628492d2e5148492c4944108a00",
    ),
    (
        "dpa:deflate:compress",
        "level9",
        &[("level", "9")],
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
        "4b29485448cecf2d284a2d2e5628492d2e5148492c4944108a00",
    ),
    (
        "dpa:deflate:decompress",
        "python",
        &[],
        "4b29485448cecf2d284a2d2e5628492d2e5148492c4944108a00",
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
    ),
    (
        "dpa:deflate:decompress",
        "python-level9",
        &[],
        "4b29485448cecf2d284a2d2e5628492d2e5148492c4944108a00",
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
    ),
    (
        "dpa:brotli:compress",
        "default-q11",
        &[],
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
        "1b2000f81da9539fbb514546d7202161742a0caee15004127054011add087a04c329",
    ),
    (
        "dpa:brotli:compress",
        "quality4",
        &[("quality", "4")],
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
        "1b200000444f96eae5f8211af39722504591ea88dcb96f096e19455300",
    ),
    (
        "dpa:brotli:decompress",
        "python-q5",
        &[],
        "1b20000004ea64a9dee76888c6e673164580c9023bad0b72270eee376bcb24",
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
    ),
    (
        "dpa:brotli:decompress",
        "python-q1",
        &[],
        "0b108064706120636f6d707265737320746573742064617461206461746120646174612103",
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
    ),
    (
        "dpa:lzma:compress",
        "xz",
        &[],
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
        "fd377a585a000000ff12d9410200210116000000742fe5a301002064706120636f6d70726573732074657374206461746120646174612064617461210000000000013121c7a2b2aa06729e7a010000000000595a",
    ),
    (
        "dpa:lzma:compress",
        "lzma-alone",
        &[("format", "lzma")],
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
        "5d00008000ffffffffffffffff00321c0841183e80a04a4cdb850487d822916fd5bdac67b62753c38360589829d9b8503699ffffa1e60000",
    ),
    (
        "dpa:lzma:decompress",
        "python-xz",
        &[],
        "fd377a585a000004e6d6b4460200210116000000742fe5a3e00020001c5d00321c0841183e80a04a4cdb85e017ab198bb7ea732f3a152945e0000000caf116ab26e5f57a000138218e19707b1fb6f37d010000000004595a",
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
    ),
    (
        "dpa:lzma:decompress",
        "python-lzma-alone",
        &[("format", "lzma")],
        "5d00008000ffffffffffffffff00321c0841183e80a04a4cdb85e017ab198bb7ea732f3a15297346dbffffea074000",
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
    ),
    (
        "dpa:bzip2:compress",
        "default-q9",
        &[],
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
        "425a683931415926535971a443ce000008918060002e02dc002000310340d018a0d0dea982225e5f1ed2a347a8ed8a0cf8bb9229c284838d221e70",
    ),
    (
        "dpa:bzip2:compress",
        "quality1",
        &[("quality", "1")],
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
        "425a683131415926535971a443ce000008918060002e02dc002000310340d018a0d0dea982225e5f1ed2a347a8ed8a0cf8bb9229c284838d221e70",
    ),
    (
        "dpa:bzip2:decompress",
        "python-q9",
        &[],
        "425a683931415926535971a443ce000008918060002e02dc002000310340d018a0d0dea982225e5f1ed2a347a8ed8a0cf8bb9229c284838d221e70",
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
    ),
    (
        "dpa:bzip2:decompress",
        "python-q1",
        &[],
        "425a683131415926535971a443ce000008918060002e02dc002000310340d018a0d0dea982225e5f1ed2a347a8ed8a0cf8bb9229c284838d221e70",
        "64706120636f6d7072657373207465737420646174612064617461206461746121",
    ),
];

#[test]
fn codec_golden_vectors_match_engine() {
    check_vectors("codec", CODEC_VECTORS);
}

#[test]
fn codec_golden_vectors_are_unique_and_reference_known_ops() {
    check_unique(CODEC_VECTORS);
}

#[test]
fn every_codec_op_has_a_golden_vector() {
    check_coverage("codec", &covered_ops(CODEC_VECTORS));
}

// Crypto-category golden vectors (all 36 ops: AES/Blowfish/DES/3DES/SM4
// block modes incl. GCM, SM4-CBC-MAC/CMAC, ChaCha20, RC4, TEA/XTEA/XXTEA,
// XOR and XOR bruteforce, HMAC/PBKDF2/HKDF, RSA/ECDSA/SM2 verify). Expected
// outputs come from independent Python references (pycryptodome, cryptography,
// Python hashlib/hmac, pure-Python ChaCha20/TEA family/XOR/HKDF/PBKDF2/SM4
// CMAC references, gmssl SM3) and fixture signatures verified with
// cryptography; verify ops return exact "true\n" / "false\n" text.
const CRYPTO_VECTORS: &[Vector] = &[
    (
        "dpa:aes:encrypt",
        "cbc-pkcs7",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("iv", "0x101112131415161718191a1b1c1d1e1f"),
        ],
        "6470612061657320676f6c64656e20766563746f7221",
        "91a4055d5cd13887b791713fe42497c0921a4e889cfb42ee8d58b8335074d344",
    ),
    (
        "dpa:aes:decrypt",
        "cbc-pkcs7",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("iv", "0x101112131415161718191a1b1c1d1e1f"),
        ],
        "91a4055d5cd13887b791713fe42497c0921a4e889cfb42ee8d58b8335074d344",
        "6470612061657320676f6c64656e20766563746f7221",
    ),
    (
        "dpa:aes:encrypt",
        "ecb-none-256",
        &[
            (
                "key",
                "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            ),
            ("mode", "ecb"),
            ("padding", "none"),
        ],
        "000102030405060708090a0b0c0d0e0f",
        "5a6e045708fb7196f02e553d02c3a692",
    ),
    (
        "dpa:aes:decrypt",
        "ecb-none-256",
        &[
            (
                "key",
                "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            ),
            ("mode", "ecb"),
            ("padding", "none"),
        ],
        "5a6e045708fb7196f02e553d02c3a692",
        "000102030405060708090a0b0c0d0e0f",
    ),
    (
        "dpa:aes:encrypt",
        "ctr",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("mode", "ctr"),
            ("iv", "0x101112131415161718191a1b1c1d1e1f"),
        ],
        "73747265616d206d6f646520706c61696e74657874206f7665722031362062797465732121",
        "748a9d1180b82303ff6a8b31fef8f3fafcb6a07cac2ced74230b5d53bdd9bc71be444b4614",
    ),
    (
        "dpa:aes:decrypt",
        "ctr",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("mode", "ctr"),
            ("iv", "0x101112131415161718191a1b1c1d1e1f"),
        ],
        "748a9d1180b82303ff6a8b31fef8f3fafcb6a07cac2ced74230b5d53bdd9bc71be444b4614",
        "73747265616d206d6f646520706c61696e74657874206f7665722031362062797465732121",
    ),
    (
        "dpa:aes:encrypt",
        "cfb",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("mode", "cfb"),
            ("iv", "0x101112131415161718191a1b1c1d1e1f"),
        ],
        "73747265616d206d6f646520706c61696e74657874206f7665722031362062797465732121",
        "748a9d1180b82303ff6a8b31fef8f3face11aeca4d70407fe0da59e7c68bb4106c7a6d2f48",
    ),
    (
        "dpa:aes:decrypt",
        "cfb",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("mode", "cfb"),
            ("iv", "0x101112131415161718191a1b1c1d1e1f"),
        ],
        "748a9d1180b82303ff6a8b31fef8f3face11aeca4d70407fe0da59e7c68bb4106c7a6d2f48",
        "73747265616d206d6f646520706c61696e74657874206f7665722031362062797465732121",
    ),
    (
        "dpa:aes:encrypt",
        "gcm-aad",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("mode", "gcm"),
            ("iv", "0xa0a1a2a3a4a5a6a7a8a9aaab"),
            ("aad", "aad-header"),
        ],
        "6470612061657320676f6c64656e20766563746f7221",
        "cef6599b1fec402aed17d964237c9016368d5767f136b9912a8c95cfdf954d43447759be9653",
    ),
    (
        "dpa:aes:decrypt",
        "gcm-aad",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("mode", "gcm"),
            ("iv", "0xa0a1a2a3a4a5a6a7a8a9aaab"),
            ("aad", "aad-header"),
            ("tag", "0xb9912a8c95cfdf954d43447759be9653"),
        ],
        "cef6599b1fec402aed17d964237c9016368d5767f136",
        "6470612061657320676f6c64656e20766563746f7221",
    ),
    (
        "dpa:blowfish:encrypt",
        "cbc-pkcs7",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("iv", "0x0f1e2d3c4b5a6978"),
        ],
        "6470612061657320676f6c64656e20766563746f7221",
        "a520365f99400d9bbf44722ce516b58ef1836cc60b56da9d",
    ),
    (
        "dpa:blowfish:decrypt",
        "cbc-pkcs7",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("iv", "0x0f1e2d3c4b5a6978"),
        ],
        "a520365f99400d9bbf44722ce516b58ef1836cc60b56da9d",
        "6470612061657320676f6c64656e20766563746f7221",
    ),
    (
        "dpa:blowfish:encrypt",
        "ecb-none",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("mode", "ecb"),
            ("padding", "none"),
        ],
        "3132333435363738",
        "e8f116125ad1bc6a",
    ),
    (
        "dpa:blowfish:decrypt",
        "ecb-none",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("mode", "ecb"),
            ("padding", "none"),
        ],
        "e8f116125ad1bc6a",
        "3132333435363738",
    ),
    (
        "dpa:blowfish:encrypt",
        "ctr",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("mode", "ctr"),
            ("iv", "0x0f1e2d3c4b5a6978"),
        ],
        "6470612061657320676f6c64656e20766563746f7221",
        "5e592d96e68d38f6b786232dc642befb1e8a7de44822",
    ),
    (
        "dpa:blowfish:decrypt",
        "ctr",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("mode", "ctr"),
            ("iv", "0x0f1e2d3c4b5a6978"),
        ],
        "5e592d96e68d38f6b786232dc642befb1e8a7de44822",
        "6470612061657320676f6c64656e20766563746f7221",
    ),
    (
        "dpa:des:encrypt",
        "cbc-pkcs7",
        &[("key", "0x0123456789abcdef"), ("iv", "0x1234567890abcdef")],
        "6470612061657320676f6c64656e20766563746f7221",
        "4910dff78aa2c8449829abf136a0f27fe02323ceac4bcac5",
    ),
    (
        "dpa:des:decrypt",
        "cbc-pkcs7",
        &[("key", "0x0123456789abcdef"), ("iv", "0x1234567890abcdef")],
        "4910dff78aa2c8449829abf136a0f27fe02323ceac4bcac5",
        "6470612061657320676f6c64656e20766563746f7221",
    ),
    (
        "dpa:des:encrypt",
        "ctr",
        &[
            ("key", "0x0123456789abcdef"),
            ("mode", "ctr"),
            ("iv", "0x1234567890abcdef"),
        ],
        "6470612061657320676f6c64656e20766563746f7221",
        "d9167449cfe23d051930c0b0f3ca0971f92386bb93f5",
    ),
    (
        "dpa:des:decrypt",
        "ctr",
        &[
            ("key", "0x0123456789abcdef"),
            ("mode", "ctr"),
            ("iv", "0x1234567890abcdef"),
        ],
        "d9167449cfe23d051930c0b0f3ca0971f92386bb93f5",
        "6470612061657320676f6c64656e20766563746f7221",
    ),
    (
        "dpa:des3:encrypt",
        "cbc-pkcs7",
        &[
            ("key", "0x0123456789abcdeffedcba98765432100011223344556677"),
            ("iv", "0x1234567890abcdef"),
        ],
        "6470612061657320676f6c64656e20766563746f7221",
        "d826380bcfc7f95ef3e88a48b52d0c6cd2825d9cd6de183f",
    ),
    (
        "dpa:des3:decrypt",
        "cbc-pkcs7",
        &[
            ("key", "0x0123456789abcdeffedcba98765432100011223344556677"),
            ("iv", "0x1234567890abcdef"),
        ],
        "d826380bcfc7f95ef3e88a48b52d0c6cd2825d9cd6de183f",
        "6470612061657320676f6c64656e20766563746f7221",
    ),
    (
        "dpa:des3:encrypt",
        "ctr",
        &[
            ("key", "0x0123456789abcdeffedcba98765432100011223344556677"),
            ("mode", "ctr"),
            ("iv", "0x1234567890abcdef"),
        ],
        "6470612061657320676f6c64656e20766563746f7221",
        "eaca16e9a6ed9455869d7b017e180eca236f9978352b",
    ),
    (
        "dpa:des3:decrypt",
        "ctr",
        &[
            ("key", "0x0123456789abcdeffedcba98765432100011223344556677"),
            ("mode", "ctr"),
            ("iv", "0x1234567890abcdef"),
        ],
        "eaca16e9a6ed9455869d7b017e180eca236f9978352b",
        "6470612061657320676f6c64656e20766563746f7221",
    ),
    (
        "dpa:sm4:encrypt",
        "cbc-pkcs7",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("iv", "0x000102030405060708090a0b0c0d0e0f"),
        ],
        "6470612061657320676f6c64656e20766563746f7221",
        "d4807512922585e6e7d1d0567ba18a69e9efa844edc9f45110c362e48eecf21d",
    ),
    (
        "dpa:sm4:decrypt",
        "cbc-pkcs7",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("iv", "0x000102030405060708090a0b0c0d0e0f"),
        ],
        "d4807512922585e6e7d1d0567ba18a69e9efa844edc9f45110c362e48eecf21d",
        "6470612061657320676f6c64656e20766563746f7221",
    ),
    (
        "dpa:sm4:encrypt",
        "ecb-none",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("mode", "ecb"),
            ("padding", "none"),
        ],
        "000102030405060708090a0b0c0d0e0f",
        "06989c613da668ad2a8df782e1a8f96a",
    ),
    (
        "dpa:sm4:decrypt",
        "ecb-none",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("mode", "ecb"),
            ("padding", "none"),
        ],
        "06989c613da668ad2a8df782e1a8f96a",
        "000102030405060708090a0b0c0d0e0f",
    ),
    (
        "dpa:sm4:encrypt",
        "ctr",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("mode", "ctr"),
            ("iv", "0x000102030405060708090a0b0c0d0e0f"),
        ],
        "73747265616d206d6f646520706c61696e74657874206f7665722031362062797465732121",
        "75ecee045ccb48c045e992a291c498030173683334839377bfe333d4b720cf6368bf21c1eb",
    ),
    (
        "dpa:sm4:decrypt",
        "ctr",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("mode", "ctr"),
            ("iv", "0x000102030405060708090a0b0c0d0e0f"),
        ],
        "75ecee045ccb48c045e992a291c498030173683334839377bfe333d4b720cf6368bf21c1eb",
        "73747265616d206d6f646520706c61696e74657874206f7665722031362062797465732121",
    ),
    (
        "dpa:sm4:encrypt",
        "gcm-aad",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("mode", "gcm"),
            ("iv", "0xa0a1a2a3a4a5a6a7a8a9aaab"),
            ("aad", "aad-header"),
        ],
        "6470612061657320676f6c64656e20766563746f7221",
        "8fc333d8c7ffbc63d1b0108e562c4be9e3c4dbf98490f9649124c561e488d664494342135588",
    ),
    (
        "dpa:sm4:decrypt",
        "gcm-aad",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("mode", "gcm"),
            ("iv", "0xa0a1a2a3a4a5a6a7a8a9aaab"),
            ("aad", "aad-header"),
            ("tag", "0xf9649124c561e488d664494342135588"),
        ],
        "8fc333d8c7ffbc63d1b0108e562c4be9e3c4dbf98490",
        "6470612061657320676f6c64656e20766563746f7221",
    ),
    (
        "dpa:sm4:mac",
        "pkcs7",
        &[("key", "0x0123456789abcdeffedcba9876543210")],
        "64706120736d34206d6163",
        "6c77b194243d95b259092bcacaada847",
    ),
    (
        "dpa:sm4:mac",
        "pkcs7-explicit-iv",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("iv", "0x000102030405060708090a0b0c0d0e0f"),
        ],
        "31323334353637383930616263646566",
        "e4919215ddace2881589df109f500526",
    ),
    (
        "dpa:sm4:mac",
        "none-aligned",
        &[
            ("key", "0x0123456789abcdeffedcba9876543210"),
            ("padding", "none"),
        ],
        "000102030405060708090a0b0c0d0e0f",
        "06989c613da668ad2a8df782e1a8f96a",
    ),
    (
        "dpa:sm4:cmac",
        "text",
        &[("key", "0x0123456789abcdeffedcba9876543210")],
        "64706120736d3420636d6163",
        "22dc504c31cc67053b5e8887bab33ce7",
    ),
    (
        "dpa:sm4:cmac",
        "aligned-16",
        &[("key", "0x0123456789abcdeffedcba9876543210")],
        "000102030405060708090a0b0c0d0e0f",
        "2153e9aa9db68253d06775c03483b3cc",
    ),
    (
        "dpa:sm4:cmac",
        "empty",
        &[("key", "0x0123456789abcdeffedcba9876543210")],
        "",
        "29e154322e5c7bd8ee6a25ba549b24bc",
    ),
    (
        "dpa:chacha20",
        "two-blocks-plus",
        &[
            (
                "key",
                "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            ),
            ("nonce", "0x000102030405060708090a0b"),
        ],
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f636861636861323020676f6c64656e20766563746f72206461746121",
        "103bf312c58e529a312d85bb716dcc9585c0c99bcc87e1a3b7698044c8678054f5deb846a9f00a57a3c635244e061968343e9166273587c5ab2c30b35e3061d2c9ba4a436d52e307ffca75b8d450402caa18d38439159f89c6f040a911a5c81c9ae54f87896c91fc564617f9",
    ),
    (
        "dpa:chacha20:decrypt",
        "two-blocks-plus",
        &[
            (
                "key",
                "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            ),
            ("nonce", "0x000102030405060708090a0b"),
        ],
        "103bf312c58e529a312d85bb716dcc9585c0c99bcc87e1a3b7698044c8678054f5deb846a9f00a57a3c635244e061968343e9166273587c5ab2c30b35e3061d2c9ba4a436d52e307ffca75b8d450402caa18d38439159f89c6f040a911a5c81c9ae54f87896c91fc564617f9",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f636861636861323020676f6c64656e20766563746f72206461746121",
    ),
    (
        "dpa:chacha20",
        "rfc8439-key",
        &[
            (
                "key",
                "0x807362d1e2c0a8ec0d6f0a51b7e2b6c4f8a2d3e1c9b7a60544332211ffeeddcc",
            ),
            ("nonce", "0x000000000000004a00000000"),
        ],
        "4c616469657320616e642047656e746c656d656e206f662074686520636c617373206f6620273939",
        "f306b89edee6c5e7476e42360af47f343996ba57c674091e5a61bdd6b38b1f770ff15c9dcb108c93",
    ),
    (
        "dpa:rc4",
        "rfc6229-short",
        &[("key", "Key")],
        "506c61696e74657874",
        "bbf316e8d940af0ad3",
    ),
    (
        "dpa:rc4",
        "16-byte-key",
        &[("key", "0x000102030405060708090a0b0c0d0e0f")],
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        "e99d42fa43e71fcb0ed29dcd02d02440c360934ce6a254f99787bfc2e52afd1d7b1b693c1426c43fa97e17f09e60d745",
    ),
    (
        "dpa:rc4:decrypt",
        "rfc6229-short",
        &[("key", "Key")],
        "506c61696e74657874",
        "bbf316e8d940af0ad3",
    ),
    (
        "dpa:rc4:decrypt",
        "16-byte-key",
        &[("key", "0x000102030405060708090a0b0c0d0e0f")],
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f",
        "e99d42fa43e71fcb0ed29dcd02d02440c360934ce6a254f99787bfc2e52afd1d7b1b693c1426c43fa97e17f09e60d745",
    ),
    (
        "dpa:tea:encrypt",
        "zero-known",
        &[("key", "0x00000000000000000000000000000000")],
        "0000000000000000",
        "41ea3a0a94baa940",
    ),
    (
        "dpa:tea:decrypt",
        "zero-known",
        &[("key", "0x00000000000000000000000000000000")],
        "41ea3a0a94baa940",
        "0000000000000000",
    ),
    (
        "dpa:tea:encrypt",
        "pkcs7",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("padding", "pkcs7"),
        ],
        "68656c6c6f2074656121",
        "43239954326f69acaea1dbce7bbbeee7",
    ),
    (
        "dpa:tea:decrypt",
        "pkcs7",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("padding", "pkcs7"),
        ],
        "43239954326f69acaea1dbce7bbbeee7",
        "68656c6c6f2074656121",
    ),
    (
        "dpa:xtea:encrypt",
        "zero-known",
        &[("key", "0x00000000000000000000000000000000")],
        "0000000000000000",
        "dee9d4d8f7131ed9",
    ),
    (
        "dpa:xtea:decrypt",
        "zero-known",
        &[("key", "0x00000000000000000000000000000000")],
        "dee9d4d8f7131ed9",
        "0000000000000000",
    ),
    (
        "dpa:xtea:encrypt",
        "pkcs7",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("padding", "pkcs7"),
        ],
        "68656c6c6f2074656121",
        "25f283412f9613be07df3106a35500b7",
    ),
    (
        "dpa:xtea:decrypt",
        "pkcs7",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("padding", "pkcs7"),
        ],
        "25f283412f9613be07df3106a35500b7",
        "68656c6c6f2074656121",
    ),
    (
        "dpa:xxtea:encrypt",
        "zero-vector",
        &[("key", "0x00000000000000000000000000000000")],
        "0000000000000000",
        "053704ab575d8c80",
    ),
    (
        "dpa:xxtea:decrypt",
        "zero-vector",
        &[("key", "0x00000000000000000000000000000000")],
        "053704ab575d8c80",
        "0000000000000000",
    ),
    (
        "dpa:xxtea:encrypt",
        "pkcs7",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("padding", "pkcs7"),
        ],
        "68656c6c6f2074656121",
        "1ea8a11ea2fdac93349e7862f3a298de",
    ),
    (
        "dpa:xxtea:decrypt",
        "pkcs7",
        &[
            ("key", "0x000102030405060708090a0b0c0d0e0f"),
            ("padding", "pkcs7"),
        ],
        "1ea8a11ea2fdac93349e7862f3a298de",
        "68656c6c6f2074656121",
    ),
    (
        "dpa:xor",
        "standard",
        &[("key", "0x3a91")],
        "48656c6c6f20584f5220776f726c6421",
        "72f456fd55b162de68b14dfe48fd5eb0",
    ),
    (
        "dpa:xor",
        "input-differential",
        &[("key", "0x3a91"), ("scheme", "input-differential")],
        "48656c6c6f20584f5220776f726c6421",
        "72f42409034c376f0a6f254f0503164d",
    ),
    (
        "dpa:xor",
        "cascade",
        &[("key", "ignored"), ("scheme", "cascade")],
        "48656c6c6f20584f5220776f726c6421",
        "2d0900034f78171d7257181d1e084521",
    ),
    (
        "dpa:xor:bruteforce",
        "one-byte-sample",
        &[("sample", "Hello XOR world")],
        "725f5656551a6275681a4d5548565e",
        "307833613a2048656c6c6f20584f5220776f726c640a",
    ),
    (
        "dpa:xor:bruteforce",
        "one-byte-hex-output",
        &[("sample", "Hello XOR world"), ("hex_output", "true")],
        "725f5656551a6275681a4d5548565e",
        "307833613a203438363536633663366632303538346635323230373736663732366336340a",
    ),
    (
        "dpa:hmac",
        "rfc4231-sha1",
        &[
            ("key", "0x0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
            ("algo", "sha1"),
        ],
        "4869205468657265",
        "b617318655057264e28bc0b6fb378c8ef146be00",
    ),
    (
        "dpa:hmac",
        "rfc4231-sha256",
        &[
            ("key", "0x0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
            ("algo", "sha256"),
        ],
        "4869205468657265",
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
    ),
    (
        "dpa:hmac",
        "rfc4231-sm3",
        &[
            ("key", "0x0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
            ("algo", "sm3"),
        ],
        "4869205468657265",
        "51b00d1fb49832bfb01c3ce27848e59f871d9ba938dc563b338ca964755cce70",
    ),
    (
        "dpa:hmac",
        "rfc4231-sha3-512",
        &[
            ("key", "0x0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
            ("algo", "sha3-512"),
        ],
        "4869205468657265",
        "eb3fbd4b2eaab8f5c504bd3a41465aacec15770a7cabac531e482f860b5ec7ba47ccb2c6f2afce8f88d22b6dc61380f23a668fd3888bb80537c0a0b86407689e",
    ),
    (
        "dpa:pbkdf2",
        "rfc6070-sha1",
        &[
            ("key", "password"),
            ("salt", "salt"),
            ("iterations", "1"),
            ("length", "20"),
            ("hash", "sha1"),
        ],
        "",
        "0c60c80f961f0e71f3a9b524af6012062fe037a6",
    ),
    (
        "dpa:pbkdf2",
        "sha256-4096",
        &[
            ("key", "password"),
            ("salt", "salt"),
            ("iterations", "4096"),
            ("length", "32"),
        ],
        "",
        "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
    ),
    (
        "dpa:pbkdf2",
        "input-password-sm3",
        &[
            ("salt", "0x73616c74"),
            ("iterations", "2"),
            ("length", "24"),
            ("hash", "sm3"),
        ],
        "70617373776f7264",
        "fee723a2bc966e11dffb66133f4e8df577383c78ade30e32",
    ),
    (
        "dpa:hkdf",
        "sha256-case",
        &[
            ("key", "0x0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
            ("salt", "0x000102030405060708090a0b0c"),
            ("info", "dpa-info"),
            ("length", "42"),
            ("hash", "sha256"),
        ],
        "",
        "7f8ac11dc6d8190e915fdaacfc1e87a5ebaf085ea1fb10125488765d349059025e33f4af2ff02476045d",
    ),
    (
        "dpa:hkdf",
        "input-ikm-sha1-empty-salt",
        &[("info", "dpa"), ("length", "20"), ("hash", "sha1")],
        "696e70757420696b6d",
        "aa04cfe92e7724cab54ebc8d9acc61bc213550ac",
    ),
    (
        "dpa:rsa:verify",
        "pkcs1v15-valid",
        &[
            (
                "key",
                "-----BEGIN PUBLIC KEY-----\r\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnxBGDEDs8gAjSjuCtvYk\r\nueC9OI09EJSGGiwcIenJSdXyjWGrsURPlBTlsAp5Cw/ajasZreFDWx6jxajtDfzc\r\n0C5fdoMuLFufDLSZ3Ken/yyX3QbEUMbdlUGztqCDzVo+hWT2FVnzv7ssZCBliq6z\r\nbsU/FFybA9nnlQ3ilfur85coy+Xsk0atcMs3eWVGUuknGVJmG/j1V9dk5MNVGun6\r\nNtbVvpE24T/CU5E+4Fp0cenIV3yys3KWe2iEeuTt6bFx/pawGU4R7YoSUDaGnjpn\r\nm+L7cPBk4HcL//PleSEQhjUlbhf0haf2hj6X7PBOJwTQmayfC+6MlP7LVcLWw2xJ\r\nCQIDAQAB\r\n-----END PUBLIC KEY-----\r\n",
            ),
            (
                "signature",
                "3246943f451a42c6ec0689031142f252990f51c18fc9536f35d0755c7d2c723864a05894b692fd6917a9aecc73ff144a23fda16792cde0832c532c4b9628f4d47c1932cec1e354f677bb9b1597544f69cf1acba2c2334228750e5258b000d5d21d7a37e182782b0c2afad3fbdd8369e9c3f6403bea8f669d36005bed5dc1dc2fe68ece1fc296635b99df92cf558eff805852c1b6a87ccfc3043451597ac3badc4414fd32c661cffa724a1adb0307c57a975e97266f28b71ff80d476dfb844b29bfcd4382ef18367e8e27130927642d60a955ed5c220789ec0e2f3222f6239b2624a13e7f0f9284a2d034ad939ca87efc77d6594c5061587b800f73ab72b815d2",
            ),
        ],
        "647061207075626c69632d6b657920616e616c7973697320726f756e6474726970",
        "747275650a",
    ),
    (
        "dpa:rsa:verify",
        "pkcs1v15-tampered",
        &[
            (
                "key",
                "-----BEGIN PUBLIC KEY-----\r\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnxBGDEDs8gAjSjuCtvYk\r\nueC9OI09EJSGGiwcIenJSdXyjWGrsURPlBTlsAp5Cw/ajasZreFDWx6jxajtDfzc\r\n0C5fdoMuLFufDLSZ3Ken/yyX3QbEUMbdlUGztqCDzVo+hWT2FVnzv7ssZCBliq6z\r\nbsU/FFybA9nnlQ3ilfur85coy+Xsk0atcMs3eWVGUuknGVJmG/j1V9dk5MNVGun6\r\nNtbVvpE24T/CU5E+4Fp0cenIV3yys3KWe2iEeuTt6bFx/pawGU4R7YoSUDaGnjpn\r\nm+L7cPBk4HcL//PleSEQhjUlbhf0haf2hj6X7PBOJwTQmayfC+6MlP7LVcLWw2xJ\r\nCQIDAQAB\r\n-----END PUBLIC KEY-----\r\n",
            ),
            (
                "signature",
                "3246943f451a42c6ec0689031142f252990f51c18fc9536f35d0755c7d2c723864a05894b692fd6917a9aecc73ff144a23fda16792cde0832c532c4b9628f4d47c1932cec1e354f677bb9b1597544f69cf1acba2c2334228750e5258b000d5d21d7a37e182782b0c2afad3fbdd8369e9c3f6403bea8f669d36005bed5dc1dc2fe68ece1fc296635b99df92cf558eff805852c1b6a87ccfc3043451597ac3badc4414fd32c661cffa724a1adb0307c57a975e97266f28b71ff80d476dfb844b29bfcd4382ef18367e8e27130927642d60a955ed5c220789ec0e2f3222f6239b2624a13e7f0f9284a2d034ad939ca87efc77d6594c5061587b800f73ab72b815d2",
            ),
        ],
        "647061207075626c69632d6b657920616e616c7973697320726f756e647472697021",
        "66616c73650a",
    ),
    (
        "dpa:rsa:verify",
        "pkcs1v15-base64",
        &[
            (
                "key",
                "-----BEGIN PUBLIC KEY-----\r\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnxBGDEDs8gAjSjuCtvYk\r\nueC9OI09EJSGGiwcIenJSdXyjWGrsURPlBTlsAp5Cw/ajasZreFDWx6jxajtDfzc\r\n0C5fdoMuLFufDLSZ3Ken/yyX3QbEUMbdlUGztqCDzVo+hWT2FVnzv7ssZCBliq6z\r\nbsU/FFybA9nnlQ3ilfur85coy+Xsk0atcMs3eWVGUuknGVJmG/j1V9dk5MNVGun6\r\nNtbVvpE24T/CU5E+4Fp0cenIV3yys3KWe2iEeuTt6bFx/pawGU4R7YoSUDaGnjpn\r\nm+L7cPBk4HcL//PleSEQhjUlbhf0haf2hj6X7PBOJwTQmayfC+6MlP7LVcLWw2xJ\r\nCQIDAQAB\r\n-----END PUBLIC KEY-----\r\n",
            ),
            (
                "signature",
                "lgujwnDt/er7wVIUDsWAhf7njdTMn86TQOTRN8tDtHI9EkWI8/2h+y2RaY9Muwi9Ah+dmYnZPT+e1HazqfmVjHmLI0rQ0uH4shDZJxmzjqMVEv+kW0KxXrxltDLD4We/CPtWTRDvk5kQb6LZdBT5FXaFW/eKByoKW5KNCHaEJRPm0FWvu8u9Z91lrNgXgUIQP0EPk22PlzNe0z1XoqSCUnYk6g/wOH9oraD/kNXO+ESDftvfZhC+QmX5jUpGrGJby1t31aF42f2t+bojudTBRv/9pdwnIywRDGPCK2OSkbpwSGPADXloRlvCDJrjRM/hiP2F5RdO1SUTIBwQ7S3DoQ==",
            ),
            ("sig_format", "base64"),
        ],
        "6470612072736120676f6c64656e206d7367",
        "747275650a",
    ),
    (
        "dpa:rsa:verify",
        "pss-sha256",
        &[
            (
                "key",
                "-----BEGIN PUBLIC KEY-----\r\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnxBGDEDs8gAjSjuCtvYk\r\nueC9OI09EJSGGiwcIenJSdXyjWGrsURPlBTlsAp5Cw/ajasZreFDWx6jxajtDfzc\r\n0C5fdoMuLFufDLSZ3Ken/yyX3QbEUMbdlUGztqCDzVo+hWT2FVnzv7ssZCBliq6z\r\nbsU/FFybA9nnlQ3ilfur85coy+Xsk0atcMs3eWVGUuknGVJmG/j1V9dk5MNVGun6\r\nNtbVvpE24T/CU5E+4Fp0cenIV3yys3KWe2iEeuTt6bFx/pawGU4R7YoSUDaGnjpn\r\nm+L7cPBk4HcL//PleSEQhjUlbhf0haf2hj6X7PBOJwTQmayfC+6MlP7LVcLWw2xJ\r\nCQIDAQAB\r\n-----END PUBLIC KEY-----\r\n",
            ),
            (
                "signature",
                "3e04c8b3233687a4c574e2a3d3d1ade2e337d93f7a8d80eb209c9e87c9b5fa12fbcf3fa37c24b72d8c05128853c8abd0cbc7b96af57740eea446fd5715eae5f746a25065a010db7438cc7cfbf0e823c55c9f70348ab75cda663e11a667024196acc203e8dc87411df77d74332269960cc4a62c4ca22a109e4ef87c63c4fb302a4ae8825d75b90540135f44cdd0909e3376a2f1597adc17e1b915bb8f0743a6469ee1928f120f97a95c714b994b94c4dd1dfe3224251f2a522e1bf47d27a8616a16018e817028b9c789f4dd3dfc172b4df7d811f9d993505477e7d3e258d64f7b03f018e0509f1cfe28b65f3ac842fdabc42e6f1bd2122f1704536dc970abc3c3",
            ),
            ("padding", "pss"),
        ],
        "6470612072736120676f6c64656e206d7367",
        "747275650a",
    ),
    (
        "dpa:ecdsa:verify",
        "der-valid",
        &[
            (
                "key",
                "-----BEGIN PUBLIC KEY-----\r\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8A78a7hhWAAWc7F+6tOor/VGx/qn\r\n5U1nD39MyjTCTQSPAjY+iY3ElMk/AYx6ucxFVkQCnUb5uh2fkcM3v6OJPw==\r\n-----END PUBLIC KEY-----\r\n",
            ),
            (
                "signature",
                "3046022100c417c97348b805f4201d1bfa009aea26a2d279022c95dc933515ec6ce3d337e5022100dfe79b39e3aec11d97154cf964ef32eab15848f14f5795da72d7212158aa7fc2",
            ),
        ],
        "647061207075626c69632d6b657920616e616c7973697320726f756e6474726970",
        "747275650a",
    ),
    (
        "dpa:ecdsa:verify",
        "der-tampered",
        &[
            (
                "key",
                "-----BEGIN PUBLIC KEY-----\r\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8A78a7hhWAAWc7F+6tOor/VGx/qn\r\n5U1nD39MyjTCTQSPAjY+iY3ElMk/AYx6ucxFVkQCnUb5uh2fkcM3v6OJPw==\r\n-----END PUBLIC KEY-----\r\n",
            ),
            (
                "signature",
                "3046022100c417c97348b805f4201d1bfa009aea26a2d279022c95dc933515ec6ce3d337e5022100dfe79b39e3aec11d97154cf964ef32eab15848f14f5795da72d7212158aa7fc2",
            ),
        ],
        "647061207075626c69632d6b657920616e616c7973697320726f756e647472697078",
        "66616c73650a",
    ),
    (
        "dpa:ecdsa:verify",
        "raw-valid",
        &[
            (
                "key",
                "-----BEGIN PUBLIC KEY-----\r\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8A78a7hhWAAWc7F+6tOor/VGx/qn\r\n5U1nD39MyjTCTQSPAjY+iY3ElMk/AYx6ucxFVkQCnUb5uh2fkcM3v6OJPw==\r\n-----END PUBLIC KEY-----\r\n",
            ),
            (
                "signature",
                "c417c97348b805f4201d1bfa009aea26a2d279022c95dc933515ec6ce3d337e5dfe79b39e3aec11d97154cf964ef32eab15848f14f5795da72d7212158aa7fc2",
            ),
            ("sig_type", "raw"),
        ],
        "647061207075626c69632d6b657920616e616c7973697320726f756e6474726970",
        "747275650a",
    ),
    (
        "dpa:ecdsa:verify",
        "base64-der-valid",
        &[
            (
                "key",
                "-----BEGIN PUBLIC KEY-----\r\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8A78a7hhWAAWc7F+6tOor/VGx/qn\r\n5U1nD39MyjTCTQSPAjY+iY3ElMk/AYx6ucxFVkQCnUb5uh2fkcM3v6OJPw==\r\n-----END PUBLIC KEY-----\r\n",
            ),
            (
                "signature",
                "MEYCIQDEF8lzSLgF9CAdG/oAmuomotJ5AiyV3JM1Fexs49M35QIhAN/nmznjrsEdlxVM+WTvMuqxWEjxT1eV2nLXISFYqn/C",
            ),
            ("sig_format", "base64"),
        ],
        "647061207075626c69632d6b657920616e616c7973697320726f756e6474726970",
        "747275650a",
    ),
    (
        "dpa:sm2:verify",
        "raw-valid",
        &[
            (
                "key",
                "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoEcz1UBgi0DQgAECNd64EwBzEwRBDYN2K9rb33zNCg9\nfBpq/VZSQHuHvuUBTipXw2wVDRYyTcZk4x5kMjWWCcTnmEelsWHIxzZMig==\n-----END PUBLIC KEY-----\n",
            ),
            (
                "signature",
                "d1dcccedd9fb785e0f67c16b7c52901625c0b69de9bca2144acc7be713cad2fcf7d1eae6e3a157b36c65f672f738ca8b46298bf149a6510072c431b49cd88b1c",
            ),
            ("sig_type", "raw"),
            ("distid", "example@rustcrypto.org"),
        ],
        "74657374696e67",
        "747275650a",
    ),
    (
        "dpa:sm2:verify",
        "der-valid",
        &[
            (
                "key",
                "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoEcz1UBgi0DQgAECNd64EwBzEwRBDYN2K9rb33zNCg9\nfBpq/VZSQHuHvuUBTipXw2wVDRYyTcZk4x5kMjWWCcTnmEelsWHIxzZMig==\n-----END PUBLIC KEY-----\n",
            ),
            (
                "signature",
                "3046022100d1dcccedd9fb785e0f67c16b7c52901625c0b69de9bca2144acc7be713cad2fc022100f7d1eae6e3a157b36c65f672f738ca8b46298bf149a6510072c431b49cd88b1c",
            ),
            ("sig_type", "der"),
            ("distid", "example@rustcrypto.org"),
        ],
        "74657374696e67",
        "747275650a",
    ),
    (
        "dpa:sm2:verify",
        "raw-tampered",
        &[
            (
                "key",
                "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoEcz1UBgi0DQgAECNd64EwBzEwRBDYN2K9rb33zNCg9\nfBpq/VZSQHuHvuUBTipXw2wVDRYyTcZk4x5kMjWWCcTnmEelsWHIxzZMig==\n-----END PUBLIC KEY-----\n",
            ),
            (
                "signature",
                "d1dcccedd9fb785e0f67c16b7c52901625c0b69de9bca2144acc7be713cad2fcf7d1eae6e3a157b36c65f672f738ca8b46298bf149a6510072c431b49cd88b1c",
            ),
            ("sig_type", "raw"),
            ("distid", "example@rustcrypto.org"),
        ],
        "74657374696e6721",
        "66616c73650a",
    ),
    (
        "dpa:sm2:verify",
        "der-base64-valid",
        &[
            (
                "key",
                "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoEcz1UBgi0DQgAECNd64EwBzEwRBDYN2K9rb33zNCg9\nfBpq/VZSQHuHvuUBTipXw2wVDRYyTcZk4x5kMjWWCcTnmEelsWHIxzZMig==\n-----END PUBLIC KEY-----\n",
            ),
            (
                "signature",
                "MEYCIQDR3Mzt2ft4Xg9nwWt8UpAWJcC2nem8ohRKzHvnE8rS/AIhAPfR6ubjoVezbGX2cvc4yotGKYvxSaZRAHLEMbSc2Isc",
            ),
            ("sig_type", "der"),
            ("sig_format", "base64"),
            ("distid", "example@rustcrypto.org"),
        ],
        "74657374696e67",
        "747275650a",
    ),
];

#[test]
fn crypto_golden_vectors_match_engine() {
    check_vectors("crypto", CRYPTO_VECTORS);
}

#[test]
fn crypto_golden_vectors_are_unique_and_reference_known_ops() {
    check_unique(CRYPTO_VECTORS);
}

#[test]
fn every_crypto_op_has_a_golden_vector() {
    check_coverage("crypto", &covered_ops(CRYPTO_VECTORS));
}

// Transform-category golden vectors (all 52 ops: text case, reverse, trim,
// rot13/rot47/atbash/vigenere/rail-fence, bitwise and byte transforms,
// json pretty/minify/get, regex match/replace, slice/sort/unique/count,
// split/filter, defang, sets, protocol strip ops, and the fork identity op).
// Expected outputs come from independent Python reference implementations
// written from the op specifications, not from round-tripping the engine;
// the seven bitwise ops, byteswap, dedup and not are also replayed on the
// streaming path.
const TRANSFORM_VECTORS: &[Vector] = &[
    (
        "dpa:atbash",
        "mixed",
        &[],
        "4162632058595a2120313233",
        "5a7978204342412120313233",
    ),
    (
        "dpa:rot13",
        "default13",
        &[],
        "48656c6c6f2c20576f726c642120313233",
        "55727979622c204a626579712120313233",
    ),
    (
        "dpa:rot13",
        "amount5-numeric",
        &[("amount", "5"), ("rot_numeric", "true")],
        "41626358595a3039",
        "4667684344453534",
    ),
    (
        "dpa:rot13",
        "upper-off",
        &[
            ("amount", "3"),
            ("rot_upper", "false"),
            ("rot_lower", "true"),
        ],
        "416243",
        "416543",
    ),
    (
        "dpa:rot47",
        "default",
        &[],
        "48656c6c6f2c20576f726c6421207e",
        "77363d3d405b202840433d3550204f",
    ),
    (
        "dpa:rot47",
        "amount3",
        &[("amount", "3")],
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e",
        "202425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e212223",
    ),
    (
        "dpa:vigenere:encode",
        "classic",
        &[("key", "LEMON")],
        "41545441434b41544441574e",
        "4c58464f50564546524e4852",
    ),
    (
        "dpa:vigenere:encode",
        "spaces-consume-key",
        &[("key", "LEMON")],
        "41747461636b206174206461776e21",
        "4c78666f7076206d68206f65696221",
    ),
    (
        "dpa:vigenere:decode",
        "classic",
        &[("key", "LEMON")],
        "4c58464f50564546524e4852",
        "41545441434b41544441574e",
    ),
    (
        "dpa:vigenere:decode",
        "spaces-consume-key",
        &[("key", "LEMON")],
        "4c78666f7076206d68206f65696221",
        "41747461636b206174206461776e21",
    ),
    (
        "dpa:vigenere:encode",
        "key-filtered",
        &[("key", "L3M0N")],
        "41545441434b",
        "4c46474c4f58",
    ),
    (
        "dpa:rail-fence:encode",
        "default3",
        &[],
        "5745415245444953434f5645524544464c454541544f4e4345",
        "574543524c5445455244534f45454645414f4341495644454e",
    ),
    (
        "dpa:rail-fence:encode",
        "rails4-offset2",
        &[("rails", "4"), ("offset", "2")],
        "48454c4c4f574f524c44",
        "4f4c4c5744484c4f4552",
    ),
    (
        "dpa:rail-fence:decode",
        "default3",
        &[],
        "574543524c5445455244534f45454645414f4341495644454e",
        "5745415245444953434f5645524544464c454541544f4e4345",
    ),
    (
        "dpa:rail-fence:encode",
        "rails1",
        &[("rails", "1")],
        "48454c4c4f",
        "48454c4c4f",
    ),
    (
        "dpa:rot13:bruteforce",
        "known-plaintext-pins-shift",
        &[("known_plaintext", "Hello")],
        "4b686f6f72205a72756f67",
        "73686966742032333a2048656c6c6f20576f726c640a",
    ),
    (
        "dpa:reverse",
        "bytes-default",
        &[],
        "000102feff",
        "fffe020100",
    ),
    (
        "dpa:reverse",
        "chars-utf8",
        &[("mode", "chars")],
        "6162c3a9f09f9880",
        "f09f9880c3a96261",
    ),
    (
        "dpa:reverse",
        "lines",
        &[("mode", "lines")],
        "6f6e650d0a74776f0a0a7468726565",
        "74687265650a0a74776f0a6f6e650a",
    ),
    ("dpa:upper", "all", &[], "6162632d78797a", "4142432d58595a"),
    (
        "dpa:upper",
        "words",
        &[("mode", "words")],
        "68656c6c6f20574f524c4420666f6f2d626172",
        "48656c6c6f20574f524c4420466f6f2d426172",
    ),
    (
        "dpa:upper",
        "sentences",
        &[("mode", "sentences")],
        "68656c6c6f2e20776f726c64212068690a7468657265",
        "48656c6c6f2e20576f726c64212048690a5468657265",
    ),
    (
        "dpa:upper",
        "paragraphs",
        &[("mode", "paragraphs")],
        "68656c6c6f20776f726c642e20616761696e0a7365636f6e64206c696e65",
        "48656c6c6f20776f726c642e20616761696e0a5365636f6e64206c696e65",
    ),
    (
        "dpa:lower",
        "ascii-only",
        &[],
        "41624331323321",
        "61626331323321",
    ),
    (
        "dpa:swapcase",
        "ascii",
        &[],
        "41624331323321",
        "61426331323321",
    ),
    (
        "dpa:trim",
        "ascii-whitespace",
        &[],
        "20090d0a2068656c6c6f20776f726c64200a0920",
        "68656c6c6f20776f726c64",
    ),
    ("dpa:trim", "all-whitespace", &[], "20090a20", ""),
    (
        "dpa:remove:null",
        "drop-zero",
        &[],
        "610062000063",
        "616263",
    ),
    (
        "dpa:replace",
        "literal",
        &[("from", "ab"), ("to", "XY")],
        "61626361626162",
        "58596358595859",
    ),
    (
        "dpa:replace",
        "empty-to",
        &[("from", "x"), ("to", "")],
        "6178627863",
        "616263",
    ),
    (
        "dpa:substitute",
        "ranges",
        &[("from", "a-c"), ("to", "x-z")],
        "616263646566414243",
        "78797a646566414243",
    ),
    (
        "dpa:substitute",
        "escapes-ignore-case",
        &[("from", "a-b"), ("to", "XY"), ("ignore_case", "true")],
        "614162426343",
        "585859596343",
    ),
    (
        "dpa:substitute",
        "hex-escapes",
        &[("from", "\\x00\\x01"), ("to", "AB")],
        "780079017a",
        "784179427a",
    ),
    (
        "dpa:bitwise:and",
        "key-AB",
        &[("key", "AB")],
        "48656c6c6f2c2064706121",
        "4040404041000040404001",
    ),
    (
        "dpa:bitwise:or",
        "key-AB",
        &[("key", "AB")],
        "48656c6c6f2c2064706121",
        "49676d6e6f6e6166716361",
    ),
    (
        "dpa:bitwise:xor",
        "key-AB",
        &[("key", "AB")],
        "48656c6c6f2c2064706121",
        "09272d2e2e6e6126312360",
    ),
    (
        "dpa:bitwise:rotate-left",
        "bits3",
        &[("bits", "3")],
        "8101ff",
        "0c08ff",
    ),
    (
        "dpa:bitwise:rotate-left",
        "carry-bits2",
        &[("bits", "2"), ("carry", "true")],
        "81ff01",
        "05fd04",
    ),
    (
        "dpa:bitwise:rotate-right",
        "bits3",
        &[("bits", "3")],
        "8101ff",
        "3020ff",
    ),
    (
        "dpa:bitwise:rotate-right",
        "carry-bits2",
        &[("bits", "2"), ("carry", "true")],
        "81ff01",
        "a0bf80",
    ),
    (
        "dpa:bitwise:shift-left",
        "bits3",
        &[("bits", "3")],
        "0181ff",
        "0808f8",
    ),
    (
        "dpa:bitwise:shift-right",
        "logical-bits2",
        &[("bits", "2")],
        "81ff01",
        "203f00",
    ),
    (
        "dpa:bitwise:shift-right",
        "arithmetic-bits2",
        &[("bits", "2"), ("mode", "arithmetic")],
        "81ff017f",
        "e0ff001f",
    ),
    ("dpa:not", "all", &[], "00017f80ff", "fffe807f00"),
    (
        "dpa:byteswap",
        "default4-remainder",
        &[],
        "6162636465666768696a6b",
        "6463626168676665696a6b",
    ),
    (
        "dpa:byteswap",
        "width2",
        &[("width", "2")],
        "61626364656667",
        "62616463666567",
    ),
    (
        "dpa:byteswap",
        "width8",
        &[("width", "8")],
        "31323334353637383930",
        "38373635343332313930",
    ),
    (
        "dpa:dedup",
        "bytes",
        &[],
        "616161626262636363646464",
        "61626364",
    ),
    (
        "dpa:dedup",
        "boundary-run",
        &[],
        "787878797979787878",
        "787978",
    ),
    (
        "dpa:json:minify",
        "object",
        &[],
        "7b2262223a20312c202261223a205b747275652c206e756c6c2c207b2278223a202279227d5d7d",
        "7b2262223a312c2261223a5b747275652c6e756c6c2c7b2278223a2279227d5d7d",
    ),
    (
        "dpa:json:pretty",
        "default2",
        &[],
        "7b2262223a312c2261223a5b747275652c6e756c6c2c7b2278223a2279227d5d7d",
        "7b0a20202262223a20312c0a20202261223a205b0a20202020747275652c0a202020206e756c6c2c0a202020207b0a2020202020202278223a202279220a202020207d0a20205d0a7d",
    ),
    (
        "dpa:json:pretty",
        "indent4",
        &[("indent", "4")],
        "7b2261223a7b2262223a5b312c325d7d7d",
        "7b0a202020202261223a207b0a20202020202020202262223a205b0a202020202020202020202020312c0a202020202020202020202020320a20202020202020205d0a202020207d0a7d",
    ),
    (
        "dpa:json:pretty",
        "indent-tab",
        &[("indent", "tab")],
        "7b2261223a5b315d7d",
        "7b0a092261223a205b0a0909310a095d0a7d",
    ),
    (
        "dpa:json:get",
        "string-path",
        &[("path", "user.name")],
        "7b2275736572223a207b226e616d65223a2022616c696365222c202274616773223a205b22646576222c202272757374225d7d2c20226974656d73223a205b7b226964223a20377d2c207b226964223a20397d5d7d",
        "616c696365",
    ),
    (
        "dpa:json:get",
        "array-object",
        &[("path", "items[1]")],
        "7b2275736572223a207b226e616d65223a2022616c696365222c202274616773223a205b22646576222c202272757374225d7d2c20226974656d73223a205b7b226964223a20377d2c207b226964223a20397d5d7d",
        "7b226964223a397d",
    ),
    (
        "dpa:json:get",
        "nested-array-string",
        &[("path", "user.tags[0]")],
        "7b2275736572223a207b226e616d65223a2022616c696365222c202274616773223a205b22646576222c202272757374225d7d2c20226974656d73223a205b7b226964223a20377d2c207b226964223a20397d5d7d",
        "646576",
    ),
    (
        "dpa:take:bytes",
        "range",
        &[("n", "4"), ("start", "2")],
        "6162636465666768",
        "63646566",
    ),
    (
        "dpa:take:bytes",
        "past-end",
        &[("n", "10"), ("start", "7")],
        "6162636465666768",
        "68",
    ),
    (
        "dpa:take:bytes",
        "per-line",
        &[("n", "2"), ("start", "1"), ("per_line", "true")],
        "616263640a78790a3132333435",
        "62630a790a32330a",
    ),
    (
        "dpa:drop:bytes",
        "range",
        &[("n", "3"), ("offset", "2")],
        "6162636465666768",
        "6162666768",
    ),
    (
        "dpa:drop:bytes",
        "per-line",
        &[("n", "2"), ("offset", "1"), ("per_line", "true")],
        "616263640a78790a3132333435",
        "61640a780a3134350a",
    ),
    (
        "dpa:drop:bytes",
        "zero-n",
        &[("n", "0"), ("offset", "2")],
        "616263",
        "616263",
    ),
    (
        "dpa:head",
        "first2",
        &[("n", "2")],
        "610a620a630a640a",
        "610a620a",
    ),
    ("dpa:head", "zero", &[("n", "0")], "610a62", ""),
    (
        "dpa:tail",
        "last2",
        &[("n", "2")],
        "610a620a630a640a",
        "630a640a",
    ),
    (
        "dpa:tail",
        "more-than-lines",
        &[("n", "9")],
        "610a620a",
        "610a620a",
    ),
    (
        "dpa:count",
        "sub-nonoverlap",
        &[("sub", "aa")],
        "616161616161",
        "33",
    ),
    (
        "dpa:count",
        "sub-overlap",
        &[("sub", "aba")],
        "6162616261",
        "31",
    ),
    (
        "dpa:count",
        "lines",
        &[("mode", "lines")],
        "610a620a0a630a",
        "34",
    ),
    ("dpa:count", "lines-empty", &[("mode", "lines")], "", "30"),
    (
        "dpa:split",
        "comma-default-join",
        &[("delimiter", ",")],
        "612c622c2c63",
        "610a620a0a63",
    ),
    (
        "dpa:split",
        "custom-join",
        &[("delimiter", "::"), ("join", "|")],
        "783a3a793a3a7a",
        "787c797c7a",
    ),
    ("dpa:split", "empty-input", &[("delimiter", ",")], "", ""),
    (
        "dpa:split",
        "trailing-delimiter",
        &[("delimiter", ",")],
        "612c",
        "610a",
    ),
    (
        "dpa:filter",
        "substring",
        &[("sub", "cat")],
        "6361740a646f670a636f6e636174656e6174650a",
        "6361740a636f6e636174656e6174650a",
    ),
    (
        "dpa:filter",
        "regex-invert",
        &[("sub", "^[a-z]+$"), ("regex", "true"), ("invert", "true")],
        "6162630a6131630a78797a0a3132330a",
        "6131630a3132330a",
    ),
    (
        "dpa:filter",
        "invert-substring",
        &[("sub", "x"), ("invert", "true")],
        "61780a620a63780a",
        "620a",
    ),
    (
        "dpa:sets:union",
        "default",
        &[],
        "6170706c650a62616e616e610a6368657272790a0a62616e616e610a646174650a",
        "6170706c650a62616e616e610a6368657272790a64617465",
    ),
    (
        "dpa:sets:intersection",
        "default",
        &[],
        "6170706c650a62616e616e610a6368657272790a0a62616e616e610a646174650a",
        "62616e616e61",
    ),
    (
        "dpa:sets:difference",
        "default",
        &[],
        "6170706c650a62616e616e610a6368657272790a0a62616e616e610a646174650a",
        "6170706c650a636865727279",
    ),
    (
        "dpa:sets:union",
        "custom-seps",
        &[("separator", ";;;"), ("item_separator", ",")],
        "612c2062202c20633b3b3b622c64",
        "610a620a630a64",
    ),
    (
        "dpa:sets:intersection",
        "custom-seps",
        &[("separator", ";;;"), ("item_separator", ",")],
        "612c2062202c20633b3b3b622c64",
        "62",
    ),
    (
        "dpa:sets:difference",
        "custom-seps",
        &[("separator", ";;;"), ("item_separator", ",")],
        "612c2062202c20633b3b3b622c64",
        "610a63",
    ),
    (
        "dpa:sort",
        "alpha-default",
        &[],
        "62616e616e610a6170706c650a4368657272790a",
        "4368657272790a6170706c650a62616e616e610a",
    ),
    (
        "dpa:sort",
        "bytes",
        &[("type", "bytes")],
        "63626100ff",
        "00616263ff",
    ),
    (
        "dpa:sort",
        "numeric",
        &[("type", "numeric")],
        "31300a320a2d332e350a6162630a300a",
        "6162630a2d332e350a300a320a31300a",
    ),
    (
        "dpa:sort",
        "ip",
        &[("type", "ip")],
        "31302e302e302e320a392e3235352e302e310a31302e302e302e31300a",
        "392e3235352e302e310a31302e302e302e320a31302e302e302e31300a",
    ),
    (
        "dpa:sort",
        "length",
        &[("type", "length")],
        "6363630a610a626262620a62620a",
        "610a62620a6363630a626262620a",
    ),
    ("dpa:unique", "byte-level", &[], "62616e616e61", "62616e"),
    (
        "dpa:unique",
        "separator-bar",
        &[("separator", "|")],
        "617c627c617c637c62",
        "610a620a63",
    ),
    (
        "dpa:unique",
        "display-count",
        &[("separator", "|"), ("display_count", "true")],
        "617c627c617c637c627c61",
        "3320610a3220620a312063",
    ),
    (
        "dpa:unique",
        "newline-lines",
        &[("separator", "\n")],
        "780a790a780a7a0a",
        "780a790a7a",
    ),
    (
        "dpa:regex:match",
        "digits",
        &[("pattern", "\\d+")],
        "6131322062333435206336",
        "31320a3334350a360a",
    ),
    (
        "dpa:regex:match",
        "builtin-ipv4",
        &[("builtin", "ipv4")],
        "686f737473203139322e3136382e312e313020616e642031302e302e302e31",
        "3139322e3136382e312e31300a31302e302e302e310a",
    ),
    (
        "dpa:regex:match",
        "no-hit",
        &[("pattern", "xyz")],
        "616263",
        "",
    ),
    (
        "dpa:regex:replace",
        "groups",
        &[
            ("pattern", "(\\d{4})-(\\d{2})-(\\d{2})"),
            ("replacement", "$3/$2/$1"),
        ],
        "646174653a20323032362d31302d3037206f6b",
        "646174653a2030372f31302f32303236206f6b",
    ),
    (
        "dpa:regex:replace",
        "all-and-builtin",
        &[("builtin", "uuid"), ("pattern", ""), ("replacement", "ID")],
        "612031323365343536372d653839622d313264332d613435362d34323636313431373430303020622031323365343536372d653839622d313264332d613435362d343236363134313734303030",
        "612049442062204944",
    ),
    (
        "dpa:regex:replace",
        "adjacent",
        &[("pattern", "a+"), ("replacement", "x")],
        "61616120616161",
        "782078",
    ),
    (
        "dpa:defang:ip",
        "dots",
        &[],
        "686f7374203139322e3136382e312e313020616e64203939392e312e312e31",
        "686f7374203139325b2e5d3136385b2e5d315b2e5d313020616e64203939395b2e5d315b2e5d315b2e5d31",
    ),
    (
        "dpa:defang:ipv6",
        "colons",
        &[],
        "6164647220323030313a6462383a3a3120616e64203a3a666666663a3139322e302e322e3121",
        "6164647220323030315b3a5d6462385b3a5d5b3a5d3120616e64205b3a5d5b3a5d666666665b3a5d3139322e302e322e3121",
    ),
    (
        "dpa:defang:url",
        "everything-default",
        &[],
        "56697369742068747470733a2f2f6578616d706c652e636f6d2f612e6220616e64206576696c2e6f72672e",
        "56697369742068787870733a2f2f6578616d706c655b2e5d636f6d2f615b2e5d6220616e64206576696c5b2e5d6f72675b2e5d",
    ),
    (
        "dpa:defang:url",
        "urls",
        &[("process", "urls")],
        "7365652068747470733a2f2f612e6578616d706c652e636f6d2f7820616e6420706c61696e2e62697a2c20687474703a2f2f622e746573742f79",
        "7365652068787870733a2f2f615b2e5d6578616d706c655b2e5d636f6d2f7820616e6420706c61696e2e62697a2c20687878703a2f2f625b2e5d746573742f79",
    ),
    (
        "dpa:defang:url",
        "domains",
        &[("process", "domains")],
        "7365652068747470733a2f2f612e6578616d706c652e636f6d2f7820616e6420706c61696e2e62697a2c20687474703a2f2f622e746573742f79",
        "7365652068787870733a2f2f615b2e5d6578616d706c655b2e5d636f6d2f7820616e6420706c61696e5b2e5d62697a2c20687878703a2f2f625b2e5d746573742f79",
    ),
    (
        "dpa:defang:url",
        "flags-off",
        &[
            ("process", "urls"),
            ("escape_http", "false"),
            ("escape_dots", "false"),
            ("escape_scheme", "true"),
        ],
        "676f20687474703a2f2f612e6578616d706c652f78206e6f77",
        "676f20687474705b3a2f2f5d612e6578616d706c652f78206e6f77",
    ),
    (
        "dpa:strip:ethernet",
        "payload",
        &[],
        "00112233445566778899aabb080049502d5041594c4f4144",
        "49502d5041594c4f4144",
    ),
    (
        "dpa:strip:ipv4",
        "ihl20",
        &[],
        "450000140000000040060000010203040506070854435044415441",
        "54435044415441",
    ),
    (
        "dpa:strip:ipv4",
        "ihl24",
        &[],
        "4600000000000000400600000102030405060708090a0b0c4f5054",
        "4f5054",
    ),
    (
        "dpa:strip:ipv6",
        "payload",
        &[],
        "600000000000000000000000000000000000000000000000000000000000000000000000000000005636504159",
        "5636504159",
    ),
    (
        "dpa:strip:tcp",
        "doff20",
        &[],
        "000100020000000100000000501800000000000048545450",
        "48545450",
    ),
    (
        "dpa:strip:tcp",
        "doff32",
        &[],
        "0001000200000001000000008018000000000000000000000000000000000000544c53",
        "544c53",
    ),
    (
        "dpa:strip:udp",
        "payload",
        &[],
        "00350035000b0000444e5351",
        "444e5351",
    ),
    (
        "dpa:fork",
        "identity-default",
        &[],
        "610a620a63",
        "610a620a63",
    ),
    (
        "dpa:fork",
        "identity-separator",
        &[("separator", ",")],
        "782c79",
        "782c79",
    ),
];

#[test]
fn transform_golden_vectors_match_engine() {
    check_vectors("transform", TRANSFORM_VECTORS);
}

#[test]
fn transform_golden_vectors_are_unique_and_reference_known_ops() {
    check_unique(TRANSFORM_VECTORS);
}

#[test]
fn every_transform_op_has_a_golden_vector() {
    check_coverage("transform", &covered_ops(TRANSFORM_VECTORS));
}

const ANALYZE_VECTORS: &[Vector] = &[
    (
        "dpa:analyze:file:type",
        "empty",
        &[],
        "",
        "556e6b6e6f776e2028656d70747920696e70757429",
    ),
    (
        "dpa:analyze:file:type",
        "png",
        &[],
        "89504e470d0a1a0a0000",
        "504e4720696d6167650a",
    ),
    (
        "dpa:analyze:file:type",
        "pdf",
        &[],
        "255044462d312e370a",
        "50444620646f63756d656e740a",
    ),
    (
        "dpa:analyze:file:type",
        "zip",
        &[],
        "504b03041400",
        "5a495020617263686976650a",
    ),
    (
        "dpa:analyze:file:type",
        "elf",
        &[],
        "7f454c4602010100",
        "454c462065786563757461626c650a",
    ),
    (
        "dpa:analyze:file:type",
        "wasm",
        &[],
        "0061736d01000000",
        "576562417373656d626c792062696e6172790a",
    ),
    (
        "dpa:analyze:file:type",
        "macho-java",
        &[],
        "cafebabe00000034",
        "4d6163682d4f206661742062696e6172790a4a61766120636c6173730a",
    ),
    (
        "dpa:analyze:file:type",
        "ascii-lf",
        &[],
        "68656c6c6f0a776f726c640a",
        "506c61696e2074657874202841534349492920284c46290a",
    ),
    (
        "dpa:analyze:file:type",
        "ascii-crlf",
        &[],
        "610d0a620d0a",
        "506c61696e20746578742028415343494929202843524c46290a",
    ),
    (
        "dpa:analyze:file:type",
        "utf8-bom",
        &[],
        "efbbbf6869",
        "5554462d3820424f4d0a",
    ),
    (
        "dpa:analyze:file:type",
        "utf16le-nobom",
        &[],
        "48006900",
        "506c61696e207465787420285554462d382920284c46290a",
    ),
    (
        "dpa:analyze:file:type",
        "utf8-ctrl",
        &[],
        "0001020304",
        "506c61696e207465787420285554462d382920284c46290a",
    ),
    (
        "dpa:analyze:file:type",
        "unknown",
        &[],
        "8081feff00",
        "556e6b6e6f776e2066696c6520747970650a",
    ),
    (
        "dpa:analyze:hash",
        "sha256-length",
        &[],
        "30313233343536373839616263646566303132333435363738396162636465663031323334353637383961626364656630313233343536373839616263646566",
        "4c656e6774683a20363420686578206368617261637465727320283332206279746573290a506f737369626c6520616c676f726974686d733a205348412d3235362c20534841332d3235362c20424c414b4532732d3235362c20424c414b4532622d3235362c20534d332c204b656363616b2d3235360a",
    ),
    (
        "dpa:analyze:hash",
        "prefixed-spaces",
        &[],
        "2020307841424142414241424142414241424142414241424142414241424142414241424142414241424142200a",
        "4c656e6774683a20343020686578206368617261637465727320283230206279746573290a506f737369626c6520616c676f726974686d733a205348412d312c20524950454d442d3136300a",
    ),
    (
        "dpa:analyze:hash",
        "non-hex",
        &[],
        "6e6f742d612d646967657374",
        "4c656e6774683a203132206865782063686172616374657273202836206279746573290a4e6f7420612068657861646563696d616c206469676573743b2070726f766964652061206865782d656e636f64656420686173682e0a",
    ),
    (
        "dpa:analyze:hash",
        "unknown-length",
        &[],
        "6162636461626364616263646162636461626364",
        "4c656e6774683a20323020686578206368617261637465727320283130206279746573290a4e6f206b6e6f776e206861736820616c676f726974686d206d617463686573203230206865782063686172732e0a",
    ),
    (
        "dpa:entropy",
        "empty",
        &[],
        "",
        "302e3030303030302062697473207065722062797465",
    ),
    (
        "dpa:entropy",
        "uniform",
        &[],
        "41414141",
        "302e3030303030302062697473207065722062797465",
    ),
    (
        "dpa:entropy",
        "two-symbols",
        &[],
        "41424142",
        "312e3030303030302062697473207065722062797465",
    ),
    (
        "dpa:entropy",
        "base10",
        &[("scale", "base10")],
        "41424142",
        "302e33303130333020646563696d616c20646967697473207065722062797465",
    ),
    (
        "dpa:entropy",
        "base256",
        &[("scale", "base256")],
        "41424142",
        "302e313235303030206279746573207065722062797465",
    ),
    (
        "dpa:entropy",
        "unknown-scale",
        &[("scale", "nope")],
        "41424142",
        "312e3030303030302062697473207065722062797465",
    ),
    (
        "dpa:freq:distribution",
        "default-sort",
        &[],
        "6161626262000a",
        "307836322020622020202020202020203320202034322e3836250a307836312020612020202020202020203220202032382e3537250a3078303020202e2e20202020202020203120202031342e3239250a3078306120202e2e20202020202020203120202031342e3239250a",
    ),
    (
        "dpa:freq:distribution",
        "no-ascii",
        &[("show_ascii", "false")],
        "610a0061",
        "30783631202020202020203220202035302e3030250a30783030202020202020203120202032352e3030250a30783061202020202020203120202032352e3030250a",
    ),
    ("dpa:ic", "all-same", &[], "41414141", "312e303030303030"),
    ("dpa:ic", "two-pairs", &[], "41414242", "302e333333333333"),
    ("dpa:ic", "empty", &[], "", "302e303030303030"),
    ("dpa:ic", "one-byte", &[], "5a", "302e303030303030"),
    (
        "dpa:distance:hamming",
        "default-bytes",
        &[],
        "6162630a0a616264",
        "31",
    ),
    (
        "dpa:distance:hamming",
        "bits-mode",
        &[("mode", "bits")],
        "610a0a62",
        "32",
    ),
    (
        "dpa:distance:hamming",
        "custom-sep",
        &[("separator", ",")],
        "61622c6364",
        "32",
    ),
    (
        "dpa:distance:hamming",
        "unknown-mode-is-bytes",
        &[("mode", "nope")],
        "610a0a62",
        "31",
    ),
    (
        "dpa:distance:levenshtein",
        "default",
        &[],
        "6b697474656e0a0a73697474696e67",
        "33",
    ),
    (
        "dpa:distance:levenshtein",
        "damerau",
        &[("algorithm", "damerau")],
        "61620a0a6261",
        "31",
    ),
    (
        "dpa:distance:levenshtein",
        "lcs",
        &[("algorithm", "LCS")],
        "61626364650a0a616365",
        "32",
    ),
    (
        "dpa:distance:levenshtein",
        "custom-costs",
        &[
            ("insert_cost", "1"),
            ("delete_cost", "2"),
            ("substitute_cost", "5"),
        ],
        "6162630a0a616278",
        "33",
    ),
    (
        "dpa:similarity:jaccard",
        "half",
        &[],
        "610a620a630a0a620a630a64",
        "302e353030303030",
    ),
    (
        "dpa:similarity:jaccard",
        "trim-and-empty",
        &[],
        "2061200a2061200a2062200a0a2062200a206320",
        "302e333333333333",
    ),
    (
        "dpa:similarity:jaccard",
        "both-empty",
        &[],
        "0a0a20200a",
        "312e303030303030",
    ),
    (
        "dpa:datetime:parse",
        "mixed-formats",
        &[],
        "323032342d30312d30325430333a30343a30355a0a323032342d30312d30322030333a30343a30350a323032342f30312f30322030393a30343a3035202b303830300a323032342d30312d30320a323032342d30312d30322030333a30340a313730343136343634350a",
        "323032342d30312d30325430333a30343a30355a0a323032342d30312d30325430333a30343a30355a0a323032342d30312d30325430313a30343a30355a0a323032342d30312d30325430303a30303a30305a0a323032342d30312d30325430333a30343a30305a0a323032342d30312d30325430333a30343a30355a",
    ),
    (
        "dpa:datetime:parse",
        "skip-invalid",
        &[("on_error", "skip")],
        "323032342d30312d30325430333a30343a30355a0a6e6f74206120646174650a323032332d31322d33310a",
        "323032342d30312d30325430333a30343a30355a0a323032332d31322d33315430303a30303a30305a0a23205b6470615d20736b6970706564203120696e76616c6964206c696e65287329",
    ),
    ("dpa:datetime:parse", "empty", &[], "", ""),
    (
        "dpa:datetime:translate",
        "ymd-hm",
        &[("format", "%Y-%m-%d %H:%M")],
        "323032342d30312d30325430333a30343a30355a0a323032342f30312f30322030393a30343a3035202b303830300a",
        "323032342d30312d30322030333a30340a323032342d30312d30322030313a3034",
    ),
    (
        "dpa:datetime:translate",
        "skip",
        &[("format", "%d/%m/%Y"), ("on_error", "skip")],
        "323032342d30312d30325430333a30343a30355a0a6261640a",
        "30322f30312f323032340a23205b6470615d20736b6970706564203120696e76616c6964206c696e65287329",
    ),
    (
        "dpa:datetime:delta",
        "diff-day",
        &[],
        "323032342d30312d30315430303a30303a30305a0a323032342d30312d30325430323a30333a30345a",
        "3933373834207365636f6e647320283120646179203220686f7572732033206d696e757465732034207365636f6e647329",
    ),
    (
        "dpa:datetime:delta",
        "diff-negative",
        &[],
        "323032342d30312d30325430323a30333a30345a0a323032342d30312d30315430303a30303a30305a",
        "2d3933373834207365636f6e647320283120646179203220686f7572732033206d696e757465732034207365636f6e647329",
    ),
    (
        "dpa:datetime:delta",
        "diff-seconds",
        &[],
        "323032342d30312d30315430303a30303a30305a0a323032342d30312d30315430303a30303a30315a",
        "31207365636f6e64202831207365636f6e6429",
    ),
    (
        "dpa:datetime:delta",
        "delta-negative",
        &[("operation", "delta")],
        "323032342d30312d30315430303a30303a30305a0a2d31682033306d",
        "323032332d31322d33315432323a33303a30305a",
    ),
    (
        "dpa:datetime:delta",
        "delta-days",
        &[("operation", "delta")],
        "323032342d30312d30315430303a30303a30305a0a3264203668",
        "323032342d30312d30335430363a30303a30305a",
    ),
    (
        "dpa:parse:ethernet",
        "raw-ipv4",
        &[],
        "00112233445566778899aabb0800450001",
        "7b226473745f6d6163223a2230303a31313a32323a33333a34343a3535222c227372635f6d6163223a2236363a37373a38383a39393a61613a6262222c22657468657274797065223a22307830383030222c226574686572747970655f6e616d65223a2249507634222c227061796c6f61645f6279746573223a337d",
    ),
    (
        "dpa:parse:ethernet",
        "hex-auto-ipv6",
        &[("input_type", "auto")],
        "6161626263636464656566663130323033303430353036303836646436303030",
        "7b226473745f6d6163223a2261613a62623a63633a64643a65653a6666222c227372635f6d6163223a2231303a32303a33303a34303a35303a3630222c22657468657274797065223a22307838366464222c226574686572747970655f6e616d65223a2249507636222c227061796c6f61645f6279746573223a327d",
    ),
    (
        "dpa:parse:ipv4",
        "tcp-flags",
        &[],
        "45100018123440004006abcd0a000001c0a80102deadbeef",
        "7b2276657273696f6e223a342c2269686c223a32302c22746f73223a31362c22746f74616c5f6c656e677468223a32342c226964656e74696669636174696f6e223a343636302c22666c616773223a7b227265736572766564223a302c226466223a312c226d66223a307d2c22667261676d656e745f6f6666736574223a302c2274746c223a36342c2270726f746f636f6c223a2254435020283629222c226865616465725f636865636b73756d223a22307861626364222c22737263223a2231302e302e302e31222c22647374223a223139322e3136382e312e32222c226f7074696f6e735f6279746573223a302c227061796c6f61645f6279746573223a347d",
    ),
    (
        "dpa:parse:ipv4",
        "options-hex-input",
        &[("input_type", "hex")],
        "34363230303031343132333432303031343031316566303161633130303030316163313030303032303130323033303439393838",
        "7b2276657273696f6e223a342c2269686c223a32342c22746f73223a33322c22746f74616c5f6c656e677468223a32302c226964656e74696669636174696f6e223a343636302c22666c616773223a7b227265736572766564223a302c226466223a302c226d66223a317d2c22667261676d656e745f6f6666736574223a312c2274746c223a36342c2270726f746f636f6c223a225544502028313729222c226865616465725f636865636b73756d223a22307865663031222c22737263223a223137322e31362e302e31222c22647374223a223137322e31362e302e32222c226f7074696f6e735f6279746573223a342c227061796c6f61645f6279746573223a327d",
    ),
    (
        "dpa:parse:ipv6",
        "udp-payload",
        &[],
        "62a123450008114020010db800000000000000000000000120010db8000000000000000000000002cafebabe00010002",
        "7b2276657273696f6e223a362c22747261666669635f636c617373223a34322c22666c6f775f6c6162656c223a37343536352c227061796c6f61645f6c656e677468223a382c226e6578745f686561646572223a225544502028313729222c22686f705f6c696d6974223a36342c22737263223a22323030313a6462383a3a31222c22647374223a22323030313a6462383a3a32222c227061796c6f61645f6279746573223a387d",
    ),
    (
        "dpa:parse:tcp",
        "syn-ack-data",
        &[],
        "04d201bb01020304050607085118faf0beef0000616263",
        "7b227372635f706f7274223a313233342c226473745f706f7274223a3434332c2273657175656e6365223a31363930393036302c2261636b6e6f776c6564676d656e74223a38343238313039362c22646174615f6f6666736574223a32302c22666c616773223a7b226e73223a312c22637772223a302c22656365223a302c22757267223a302c2261636b223a312c22707368223a312c22727374223a302c2273796e223a302c2266696e223a307d2c2277696e646f77223a36343234302c22636865636b73756d223a22307862656566222c22757267656e745f706f696e746572223a302c226f7074696f6e735f6279746573223a302c227061796c6f61645f6279746573223a337d",
    ),
    (
        "dpa:parse:tcp",
        "options",
        &[],
        "00501f90000000010000000260020064000100070101080adead",
        "7b227372635f706f7274223a38302c226473745f706f7274223a383038302c2273657175656e6365223a312c2261636b6e6f776c6564676d656e74223a322c22646174615f6f6666736574223a32342c22666c616773223a7b226e73223a302c22637772223a302c22656365223a302c22757267223a302c2261636b223a302c22707368223a302c22727374223a302c2273796e223a312c2266696e223a307d2c2277696e646f77223a3130302c22636865636b73756d223a22307830303031222c22757267656e745f706f696e746572223a372c226f7074696f6e735f6279746573223a342c227061796c6f61645f6279746573223a327d",
    ),
    (
        "dpa:parse:udp",
        "basic",
        &[],
        "003514e9000cabcd64617461",
        "7b227372635f706f7274223a35332c226473745f706f7274223a353335332c226c656e677468223a31322c22636865636b73756d223a22307861626364222c227061796c6f61645f6279746573223a347d",
    ),
    (
        "dpa:parse:udp",
        "auto-raw-fallback",
        &[("input_type", "auto")],
        "6e6f746865782121",
        "7b227372635f706f7274223a32383237312c226473745f706f7274223a32393830302c226c656e677468223a32353937362c22636865636b73756d223a22307832313231222c227061796c6f61645f6279746573223a307d",
    ),
    (
        "dpa:parse:udp",
        "hex-input",
        &[("input_type", "hex")],
        "303033353134653930303063616263643634363137343631",
        "7b227372635f706f7274223a35332c226473745f706f7274223a353335332c226c656e677468223a31322c22636865636b73756d223a22307861626364222c227061796c6f61645f6279746573223a347d",
    ),
    (
        "dpa:parse:tls",
        "clienthello-sni-appdata",
        &[],
        "1603030045010000410303000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f0000041301c02f0100001400000010000900000b6578616d706c652e636f6d1703030003616263",
        "7b227265636f726473223a5b7b22636f6e74656e745f74797065223a2248616e647368616b65222c22636f6e74656e745f747970655f636f6465223a32322c2276657273696f6e223a22307830333033222c227265636f72645f6c656e677468223a36392c2268616e647368616b65223a7b2274797065223a22436c69656e7448656c6c6f222c22747970655f636f6465223a312c226d6573736167655f6c656e677468223a36352c22636c69656e745f76657273696f6e223a22307830333033222c226369706865725f7375697465735f636f756e74223a322c22636f6d7072657373696f6e5f6d6574686f64735f636f756e74223a312c227365727665725f6e616d65223a226578616d706c652e636f6d222c22657874656e73696f6e735f636f756e74223a317d7d2c7b22636f6e74656e745f74797065223a224170706c69636174696f6e44617461222c22636f6e74656e745f747970655f636f6465223a32332c2276657273696f6e223a22307830333033222c227265636f72645f6c656e677468223a337d5d2c227265636f72645f636f756e74223a327d",
    ),
    (
        "dpa:parse:tls",
        "empty",
        &[],
        "",
        "7b227265636f726473223a5b5d2c227265636f72645f636f756e74223a307d",
    ),
    (
        "dpa:x509",
        "sm2-cert-der",
        &[],
        "308201a030820147a003020102021446699bb298b4fbd908ee430107cea7dfcd371563300a06082a811ccf5501837530263116301406035504030c0d534d3220546573742043657274310c300a060355040a0c03647061301e170d3236313031363134313630385a170d3336313031333134313630385a30263116301406035504030c0d534d3220546573742043657274310c300a060355040a0c036470613059301306072a8648ce3d020106082a811ccf5501822d03420004e386e8eb12487c267f62e2b1ab813ed8b84449a7d26dafdeedc58a640d74952c6f6b720cd61f6810ea44da008d5a97d0f24f77e6882e762ac3e89fad437d1402a3533051301d0603551d0e04160414da26187e74db93c85beef9a1b56f6e7b655e68bb301f0603551d23041830168014da26187e74db93c85beef9a1b56f6e7b655e68bb300f0603551d130101ff040530030101ff300a06082a811ccf5501837503470030440220065e81f063134b8e3a5592acc82f11584b999f990bedcc683138cfdda699b61e022012b0368b395d9c2c2e178520b8f3b548f7daff85ba9871283b0d7a3cd01d3889",
        "7b0a20202276657273696f6e223a20225633222c0a20202273657269616c223a202234363639396262323938623466626439303865653433303130376365613764666364333731353633222c0a2020227369676e61747572655f616c676f726974686d223a207b0a20202020226f6964223a2022312e322e3135362e31303139372e312e353031220a20207d2c0a202022697373756572223a2022434e3d534d32205465737420436572742c204f3d647061222c0a20202276616c6964697479223a207b0a20202020226e6f745f6265666f7265223a20224672692c203136204f637420323032362031343a31363a3038202b30303030222c0a20202020226e6f745f6166746572223a20224d6f6e2c203133204f637420323033362031343a31363a3038202b30303030220a20207d2c0a2020227375626a656374223a2022434e3d534d32205465737420436572742c204f3d647061222c0a2020227375626a6563745f7075626c69635f6b6579223a207b0a2020202022616c676f726974686d5f6f6964223a2022312e322e3834302e31303034352e322e31222c0a20202020226465725f686578223a202230346533383665386562313234383763323637663632653262316162383133656438623834343439613764323664616664656564633538613634306437343935326336663662373230636436316636383130656134346461303038643561393764306632346637376536383832653736326163336538396661643433376431343032222c0a202020202263757276655f6f6964223a2022312e322e3135362e31303139372e312e333031222c0a20202020226375727665223a2022736d32222c0a202020202262697473223a203235362c0a2020202022706f696e745f76616c6964223a20747275650a20207d2c0a2020227375626a6563745f616c745f6e616d65223a206e756c6c0a7d",
    ),
    (
        "dpa:x509",
        "ed25519-san",
        &[],
        "3082015c3082010ea00302010202041234abcd300506032b65703031310b300906035504061302434e310c300a060355040a0c034450413114301206035504030c0b6470612e6578616d706c65301e170d3234303130323033303430355a170d3235303130323033303430355a3031310b300906035504061302434e310c300a060355040a0c034450413114301206035504030c0b6470612e6578616d706c65302a300506032b657003210003a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8a348304630440603551d11043d303b820b6470612e6578616d706c65810f6f7073406470612e6578616d706c65861568747470733a2f2f6470612e6578616d706c652f788704c0000207300506032b6570034100753b6a6a577cf567f435e9dccd4a6f819e1d2ef72b767df5bf26f1968fa1479c49aa30ce48e853f7486dd2bd65aabce34f255b2b2b1ccf9560faa2cae31acc0d",
        "7b0a20202276657273696f6e223a20225633222c0a20202273657269616c223a20223132333461626364222c0a2020227369676e61747572655f616c676f726974686d223a207b0a20202020226f6964223a2022312e332e3130312e313132220a20207d2c0a202022697373756572223a2022433d434e2c204f3d4450412c20434e3d6470612e6578616d706c65222c0a20202276616c6964697479223a207b0a20202020226e6f745f6265666f7265223a20225475652c203032204a616e20323032342030333a30343a3035202b30303030222c0a20202020226e6f745f6166746572223a20225468752c203032204a616e20323032352030333a30343a3035202b30303030220a20207d2c0a2020227375626a656374223a2022433d434e2c204f3d4450412c20434e3d6470612e6578616d706c65222c0a2020227375626a6563745f7075626c69635f6b6579223a207b0a2020202022616c676f726974686d5f6f6964223a2022312e332e3130312e313132222c0a20202020226465725f686578223a202230336131303762666633636531306265316437306464313865373462633039393637653464363330396261353064356631646463383636343132353533316238220a20207d2c0a2020227375626a6563745f616c745f6e616d65223a205b0a2020202022444e533a6470612e6578616d706c65222c0a2020202022454d41494c3a6f7073406470612e6578616d706c65222c0a20202020225552493a68747470733a2f2f6470612e6578616d706c652f78222c0a202020202249503a3139322e302e322e37220a20205d0a7d",
    ),
    (
        "dpa:x509",
        "raw-pem",
        &[("raw", "true")],
        "2d2d2d2d2d424547494e2043455254494649434154452d2d2d2d2d0a4d4949426f444343415565674177494241674955526d6d62737069302b396b49376b4d424238366e3338303346574d77436759494b6f45637a315542673355770a4a6a45574d425147413155454177774e553030794946526c63335167513256796444454d4d416f4741315545436777445a4842684d423458445449324d5441780a4e6a45304d5459774f466f5844544d324d5441784d7a45304d5459774f466f774a6a45574d425147413155454177774e553030794946526c63335167513256790a6444454d4d416f4741315545436777445a4842684d466b77457759484b6f5a497a6a3043415159494b6f45637a31554267693044516741453434626f36784a490a66435a2f59754b787134452b324c68455361665362612f653763574b5a4131306c5378766133494d3168396f454f70453267434e57706651386b3933356f67750a64697244364a2b745133305541714e544d464577485159445652304f42425945464e6f6d4748353032355049572b37356f625676626e746c586d69374d4238470a41315564497751594d426141464e6f6d4748353032355049572b37356f625676626e746c586d69374d41384741315564457745422f7751464d414d42416638770a436759494b6f45637a315542673355445277417752414967426c364238474d5453343436565a4b73794338525745755a6e356b4c3763786f4d546a503361615a0a7468344349424b774e6f7335585a77734c686546494c6a7a74556a3332762b46757068784b44734e656a7a514854694a0a2d2d2d2d2d454e442043455254494649434154452d2d2d2d2d0a",
        "333038323031613033303832303134376130303330323031303230323134343636393962623239386234666264393038656534333031303763656137646663643337313536333330306130363038326138313163636635353031383337353330323633313136333031343036303335353034303330633064353334643332323035343635373337343230343336353732373433313063333030613036303335353034306130633033363437303631333031653137306433323336333133303331333633313334333133363330333835613137306433333336333133303331333333313334333133363330333835613330323633313136333031343036303335353034303330633064353334643332323035343635373337343230343336353732373433313063333030613036303335353034306130633033363437303631333035393330313330363037326138363438636533643032303130363038326138313163636635353031383232643033343230303034653338366538656231323438376332363766363265326231616238313365643862383434343961376432366461666465656463353861363430643734393532633666366237323063643631663638313065613434646130303864356139376430663234663737653638383265373632616333653839666164343337643134303261333533333035313330316430363033353531643065303431363034313464613236313837653734646239336338356265656639613162353666366537623635356536386262333031663036303335353164323330343138333031363830313464613236313837653734646239336338356265656639613162353666366537623635356536386262333030663036303335353164313330313031666630343035333030333031303166663330306130363038326138313163636635353031383337353033343730303330343430323230303635653831663036333133346238653361353539326163633832663131353834623939396639393062656463633638333133386366646461363939623631653032323031326230333638623339356439633263326531373835323062386633623534386637646166663835626139383731323833623064376133636430316433383839",
    ),
    (
        "dpa:csr:parse",
        "rsa-sha256-san-attr",
        &[],
        "3082029f308201870201003031310b300906035504061302434e310c300a060355040a0c034450413114301206035504030c0b6373722e6578616d706c6530820122300d06092a864886f70d01010105000382010f003082010a02820101009f10460c40ecf200234a3b82b6f624b9e0bd388d3d1094861a2c1c21e9c949d5f28d61abb1444f9414e5b00a790b0fda8dab19ade1435b1ea3c5a8ed0dfcdcd02e5f76832e2c5b9f0cb499dca7a7ff2c97dd06c450c6dd9541b3b6a083cd5a3e8564f61559f3bfbb2c6420658aaeb36ec53f145c9b03d9e7950de295fbabf39728cbe5ec9346ad70cb3779654652e9271952661bf8f557d764e4c3551ae9fa36d6d5be9136e13fc253913ee05a7471e9c8577cb2b372967b68847ae4ede9b171fe96b0194e11ed8a125036869e3a679be2fb70f064e0770bfff3e57921108635256e17f485a7f6863e97ecf04e2704d099ac9f0bee8c94fecb55c2d6c36c49090203010001a029302706092a864886f70d01090e311a301830160603551d11040f300d820b6373722e6578616d706c65300d06092a864886f70d01010b05000382010100273eb4cf32bef9976a922869efb8c0b427647878ddaf1bb66d3e55e0279fb3b5698399b39adf873cf638b010f53d9f5fb8f8333e457e8017000956117c81814ca11b734a9130c58f30e70fc4aa3a200bf3bf15aca40af1d40e675d476848433ec8ba631eaca18b909a6c3005bc6a666df9ac921ee91afe52318bf00a6442f8ad5bbe1950372e6455f16a72e30d5cf37832a7d511ec739309d54ad2b56c4e546f7a41e4b63bb7d2f99ac4300f26f87c3c8e9d733a76992ee78dcd6f7dab4fddf5e6b52488e99257e37593d36aefedb0a21a98f78e67ec391b34626407d98587e2865e69602f581d45babd041f3e47c2f04b194072c50acba6abb7252d2bd245de",
        "7b0a2020227375626a656374223a2022433d434e2c204f3d4450412c20434e3d6373722e6578616d706c65222c0a2020227375626a6563745f7075626c69635f6b6579223a207b0a2020202022616c676f726974686d5f6f6964223a2022312e322e3834302e3131333534392e312e312e31222c0a20202020226465725f686578223a2022333038323031323233303064303630393261383634383836663730643031303130313035303030333832303130663030333038323031306130323832303130313030396631303436306334306563663230303233346133623832623666363234623965306264333838643364313039343836316132633163323165396339343964356632386436316162623134343466393431346535623030613739306230666461386461623139616465313433356231656133633561386564306466636463643032653566373638333265326335623966306362343939646361376137666632633937646430366334353063366464393534316233623661303833636435613365383536346636313535396633626662623263363432303635386161656233366563353366313435633962303364396537393530646532393566626162663339373238636265356563393334366164373063623337373936353436353265393237313935323636316266386635353764373634653463333535316165396661333664366435626539313336653133666332353339313365653035613734373165396338353737636232623337323936376236383834376165346564653962313731666539366230313934653131656438613132353033363836396533613637396265326662373066303634653037373062666666336535373932313130383633353235366531376634383561376636383633653937656366303465323730346430393961633966306265653863393466656362353563326436633336633439303930323033303130303031220a20207d2c0a2020227369676e61747572655f616c676f726974686d223a2022312e322e3834302e3131333534392e312e312e3131222c0a20202261747472696275746573223a205b0a2020202022312e322e3834302e3131333534392e312e392e3134220a20205d0a7d",
    ),
    (
        "dpa:asn1:parse",
        "raw-sequence",
        &[],
        "3025020201000101ff050006092a864886f70d0101010c0268690402aabb030200ffa003020105",
        "7b0a202022746167223a202253455155454e4345222c0a2020226f6666736574223a20302c0a20202273697a65223a2033392c0a202022636f6e7374727563746564223a20747275652c0a20202276616c7565223a205b0a202020207b0a20202020202022746167223a2022494e5445474552222c0a202020202020226f6666736574223a20322c0a2020202020202273697a65223a20342c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a202020202020202022696e745f686578223a202230313030220a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a2022424f4f4c45414e222c0a202020202020226f6666736574223a20362c0a2020202020202273697a65223a20332c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a202020202020202022626f6f6c223a20747275650a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a20224e554c4c222c0a202020202020226f6666736574223a20392c0a2020202020202273697a65223a20322c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a206e756c6c0a202020207d2c0a202020207b0a20202020202022746167223a20224f424a454354204944454e544946494552222c0a202020202020226f6666736574223a2031312c0a2020202020202273697a65223a2031312c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a2020202020202020226f6964223a2022312e322e3834302e3131333534392e312e312e31220a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a202255544638537472696e67222c0a202020202020226f6666736574223a2032322c0a2020202020202273697a65223a20342c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a20202020202020202274657874223a20226869220a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a20224f4354455420535452494e47222c0a202020202020226f6666736574223a2032362c0a2020202020202273697a65223a20342c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a202020202020202022686578223a202261616262220a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a202242495420535452494e47222c0a202020202020226f6666736574223a2033302c0a2020202020202273697a65223a20342c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a202020202020202022756e757365645f62697473223a20302c0a202020202020202022686578223a20226666220a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a2022436f6e746578745370656369666963222c0a202020202020226f6666736574223a2033342c0a2020202020202273697a65223a20352c0a20202020202022636f6e7374727563746564223a20747275652c0a2020202020202276616c7565223a205b0a20202020202020207b0a2020202020202020202022746167223a2022494e5445474552222c0a20202020202020202020226f6666736574223a2033362c0a202020202020202020202273697a65223a20332c0a2020202020202020202022636f6e7374727563746564223a2066616c73652c0a202020202020202020202276616c7565223a207b0a20202020202020202020202022696e745f686578223a20223035220a202020202020202020207d0a20202020202020207d0a2020202020205d0a202020207d0a20205d0a7d",
    ),
    (
        "dpa:asn1:parse",
        "hex-no-spaces",
        &[],
        "333032353032303230313030303130316666303530303036303932613836343838366637306430313031303130633032363836393034303261616262303330323030666661303033303230313035",
        "7b0a202022746167223a202253455155454e4345222c0a2020226f6666736574223a20302c0a20202273697a65223a2033392c0a202022636f6e7374727563746564223a20747275652c0a20202276616c7565223a205b0a202020207b0a20202020202022746167223a2022494e5445474552222c0a202020202020226f6666736574223a20322c0a2020202020202273697a65223a20342c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a202020202020202022696e745f686578223a202230313030220a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a2022424f4f4c45414e222c0a202020202020226f6666736574223a20362c0a2020202020202273697a65223a20332c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a202020202020202022626f6f6c223a20747275650a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a20224e554c4c222c0a202020202020226f6666736574223a20392c0a2020202020202273697a65223a20322c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a206e756c6c0a202020207d2c0a202020207b0a20202020202022746167223a20224f424a454354204944454e544946494552222c0a202020202020226f6666736574223a2031312c0a2020202020202273697a65223a2031312c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a2020202020202020226f6964223a2022312e322e3834302e3131333534392e312e312e31220a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a202255544638537472696e67222c0a202020202020226f6666736574223a2032322c0a2020202020202273697a65223a20342c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a20202020202020202274657874223a20226869220a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a20224f4354455420535452494e47222c0a202020202020226f6666736574223a2032362c0a2020202020202273697a65223a20342c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a202020202020202022686578223a202261616262220a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a202242495420535452494e47222c0a202020202020226f6666736574223a2033302c0a2020202020202273697a65223a20342c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a202020202020202022756e757365645f62697473223a20302c0a202020202020202022686578223a20226666220a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a2022436f6e746578745370656369666963222c0a202020202020226f6666736574223a2033342c0a2020202020202273697a65223a20352c0a20202020202022636f6e7374727563746564223a20747275652c0a2020202020202276616c7565223a205b0a20202020202020207b0a2020202020202020202022746167223a2022494e5445474552222c0a20202020202020202020226f6666736574223a2033362c0a202020202020202020202273697a65223a20332c0a2020202020202020202022636f6e7374727563746564223a2066616c73652c0a202020202020202020202276616c7565223a207b0a20202020202020202020202022696e745f686578223a20223035220a202020202020202020207d0a20202020202020207d0a2020202020205d0a202020207d0a20205d0a7d",
    ),
    (
        "dpa:asn1:parse",
        "hex-with-spaces",
        &[],
        "3330203235203032203032203031203030203031203031206666203035203030203036203039203261203836203438203836206637203064203031203031203031203063203032203638203639203034203032206161206262203033203032203030206666206130203033203032203031203035",
        "7b0a202022746167223a202253455155454e4345222c0a2020226f6666736574223a20302c0a20202273697a65223a2033392c0a202022636f6e7374727563746564223a20747275652c0a20202276616c7565223a205b0a202020207b0a20202020202022746167223a2022494e5445474552222c0a202020202020226f6666736574223a20322c0a2020202020202273697a65223a20342c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a202020202020202022696e745f686578223a202230313030220a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a2022424f4f4c45414e222c0a202020202020226f6666736574223a20362c0a2020202020202273697a65223a20332c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a202020202020202022626f6f6c223a20747275650a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a20224e554c4c222c0a202020202020226f6666736574223a20392c0a2020202020202273697a65223a20322c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a206e756c6c0a202020207d2c0a202020207b0a20202020202022746167223a20224f424a454354204944454e544946494552222c0a202020202020226f6666736574223a2031312c0a2020202020202273697a65223a2031312c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a2020202020202020226f6964223a2022312e322e3834302e3131333534392e312e312e31220a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a202255544638537472696e67222c0a202020202020226f6666736574223a2032322c0a2020202020202273697a65223a20342c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a20202020202020202274657874223a20226869220a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a20224f4354455420535452494e47222c0a202020202020226f6666736574223a2032362c0a2020202020202273697a65223a20342c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a202020202020202022686578223a202261616262220a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a202242495420535452494e47222c0a202020202020226f6666736574223a2033302c0a2020202020202273697a65223a20342c0a20202020202022636f6e7374727563746564223a2066616c73652c0a2020202020202276616c7565223a207b0a202020202020202022756e757365645f62697473223a20302c0a202020202020202022686578223a20226666220a2020202020207d0a202020207d2c0a202020207b0a20202020202022746167223a2022436f6e746578745370656369666963222c0a202020202020226f6666736574223a2033342c0a2020202020202273697a65223a20352c0a20202020202022636f6e7374727563746564223a20747275652c0a2020202020202276616c7565223a205b0a20202020202020207b0a2020202020202020202022746167223a2022494e5445474552222c0a20202020202020202020226f6666736574223a2033362c0a202020202020202020202273697a65223a20332c0a2020202020202020202022636f6e7374727563746564223a2066616c73652c0a202020202020202020202276616c7565223a207b0a20202020202020202020202022696e745f686578223a20223035220a202020202020202020207d0a20202020202020207d0a2020202020205d0a202020207d0a20205d0a7d",
    ),
    (
        "dpa:ssh:parse",
        "openssh-ed25519",
        &[],
        "7373682d65643235353139204141414143334e7a6143316c5a4449314e544535414141414941414241674d454251594843416b4b4377774e4467385145524954464255574678675a47687363485234662064706140746573740a",
        "7b0a202022616c676f726974686d223a20227373682d65643235353139222c0a20202262697473223a203235362c0a2020226669656c6473223a207b0a20202020227075626c69635f6b65795f686578223a202230303031303230333034303530363037303830393061306230633064306530663130313131323133313431353136313731383139316131623163316431653166220a20207d2c0a202022666f726d6174223a20224f70656e5353482028617574686f72697a65645f6b65797329222c0a202022636f6d6d656e74223a20226470614074657374222c0a20202266696e6765727072696e745f736861323536223a20225348413235363a5a6b41736c476a466955486447662f57554c387251766b6962345054765161745556304f5551536e634341222c0a202022626c6f625f686578223a2022303030303030306237333733363832643635363433323335333533313339303030303030323030303031303230333034303530363037303830393061306230633064306530663130313131323133313431353136313731383139316131623163316431653166220a7d",
    ),
    (
        "dpa:ssh:parse",
        "pkcs8-rsa-pem",
        &[],
        "2d2d2d2d2d424547494e205055424c4943204b45592d2d2d2d2d0d0a4d494942496a414e42676b71686b6947397730424151454641414f43415138414d49494243674b43415145416e784247444544733867416a536a75437476596b0d0a756543394f493039454a53474769776349656e4a536458796a574772735552506c42546c7341703543772f616a61735a726546445778366a78616a7444667a630d0a30433566646f4d754c467566444c535a334b656e2f79795833516245554d62646c55477a747143447a566f2b6857543246566e7a763773735a43426c6971367a0d0a6273552f4646796241396e6e6c5133696c6675723835636f792b58736b306174634d73336557564755756b6e47564a6d472f6a315639646b354d4e5647756e360d0a4e7462567670453234542f435535452b3446703063656e495633797973334b576532694565755474366246782f7061774755345237596f53554461476e6a706e0d0a6d2b4c376350426b3448634c2f2f506c65534551686a556c6268663068616632686a36583750424f4a7754516d617966432b364d6c50374c56634c577732784a0d0a43514944415141420d0a2d2d2d2d2d454e44205055424c4943204b45592d2d2d2d2d0d0a",
        "7b0a202022666f726d6174223a2022504b4353233820285375626a6563745075626c69634b6579496e666f29222c0a202022616c676f726974686d5f6f6964223a2022312e322e3834302e3131333534392e312e312e31222c0a202022616c676f726974686d223a2022525341222c0a20202262697473223a20323034382c0a2020226669656c6473223a207b0a20202020226578706f6e656e745f686578223a2022303130303031222c0a20202020226d6f64756c75735f686578223a20223966313034363063343065636632303032333461336238326236663632346239653062643338386433643130393438363161326331633231653963393439643566323864363161626231343434663934313465356230306137393062306664613864616231396164653134333562316561336335613865643064666364636430326535663736383332653263356239663063623439396463613761376666326339376464303663343530633664643935343162336236613038336364356133653835363466363135353966336266626232633634323036353861616562333665633533663134356339623033643965373935306465323935666261626633393732386362653565633933343661643730636233373739363534363532653932373139353236363162663866353537643736346534633335353161653966613336643664356265393133366531336663323533393133656530356137343731653963383537376362326233373239363762363838343761653465646539623137316665393662303139346531316564386131323530333638363965336136373962653266623730663036346530373730626666663365353739323131303836333532353665313766343835613766363836336539376563663034653237303464303939616339663062656538633934666563623535633264366333366334393039220a20207d2c0a2020227375626a6563745f7075626c69635f6b65795f686578223a2022333038323031306130323832303130313030396631303436306334306563663230303233346133623832623666363234623965306264333838643364313039343836316132633163323165396339343964356632386436316162623134343466393431346535623030613739306230666461386461623139616465313433356231656133633561386564306466636463643032653566373638333265326335623966306362343939646361376137666632633937646430366334353063366464393534316233623661303833636435613365383536346636313535396633626662623263363432303635386161656233366563353366313435633962303364396537393530646532393566626162663339373238636265356563393334366164373063623337373936353436353265393237313935323636316266386635353764373634653463333535316165396661333664366435626539313336653133666332353339313365653035613734373165396338353737636232623337323936376236383834376165346564653962313731666539366230313934653131656438613132353033363836396533613637396265326662373066303634653037373062666666336535373932313130383633353235366531376634383561376636383633653937656366303465323730346430393961633966306265653863393466656362353563326436633336633439303930323033303130303031220a7d",
    ),
    (
        "dpa:ssh:parse",
        "openssh-rsa",
        &[],
        "7373682d727361204141414142334e7a6143317963324541414141444151414241414142415143664545594d514f7a7941434e4b4f344b3239695335344c30346a5430516c4959614c42776836636c4a31664b4e5961757852452b55464f5777436e6b4c4439714e71786d7434554e6248715046714f304e2f4e7a514c6c3932677934735735384d744a6e637036662f4c4a6664427352517874325651624f326f49504e576a36465a50595657664f2f7579786b4947574b72724e7578543855584a73443265655644654b562b36767a6c796a4c3565795452713177797a64355a555a533653635a556d59622b5056583132546b7731556136666f323174572b6b54626850384a546b543767576e527836636858664c4b7a63705a3761495236354f33707358482b6c72415a5468487469684a514e6f61654f6d656234767477384754676477762f382b5635495243474e535675462f5346702f6147507066733845346e424e435a724a384c376f79552f7374567774624462456b4a2072736140746573740a",
        "7b0a202022616c676f726974686d223a20227373682d727361222c0a20202262697473223a20323034382c0a2020226669656c6473223a207b0a20202020226578706f6e656e745f686578223a2022303130303031222c0a20202020226d6f64756c75735f686578223a202230303966313034363063343065636632303032333461336238326236663632346239653062643338386433643130393438363161326331633231653963393439643566323864363161626231343434663934313465356230306137393062306664613864616231396164653134333562316561336335613865643064666364636430326535663736383332653263356239663063623439396463613761376666326339376464303663343530633664643935343162336236613038336364356133653835363466363135353966336266626232633634323036353861616562333665633533663134356339623033643965373935306465323935666261626633393732386362653565633933343661643730636233373739363534363532653932373139353236363162663866353537643736346534633335353161653966613336643664356265393133366531336663323533393133656530356137343731653963383537376362326233373239363762363838343761653465646539623137316665393662303139346531316564386131323530333638363965336136373962653266623730663036346530373730626666663365353739323131303836333532353665313766343835613766363836336539376563663034653237303464303939616339663062656538633934666563623535633264366333366334393039220a20207d2c0a202022666f726d6174223a20224f70656e5353482028617574686f72697a65645f6b65797329222c0a202022636f6d6d656e74223a20227273614074657374222c0a20202266696e6765727072696e745f736861323536223a20225348413235363a4f6f365673737154733741336272694756764172616d4b734e69314e6b7564465259762f66456d694b796b222c0a202022626c6f625f686578223a2022303030303030303737333733363832643732373336313030303030303033303130303031303030303031303130303966313034363063343065636632303032333461336238326236663632346239653062643338386433643130393438363161326331633231653963393439643566323864363161626231343434663934313465356230306137393062306664613864616231396164653134333562316561336335613865643064666364636430326535663736383332653263356239663063623439396463613761376666326339376464303663343530633664643935343162336236613038336364356133653835363466363135353966336266626232633634323036353861616562333665633533663134356339623033643965373935306465323935666261626633393732386362653565633933343661643730636233373739363534363532653932373139353236363162663866353537643736346534633335353161653966613336643664356265393133366531336663323533393133656530356137343731653963383537376362326233373239363762363838343761653465646539623137316665393662303139346531316564386131323530333638363965336136373962653266623730663036346530373730626666663365353739323131303836333532353665313766343835613766363836336539376563663034653237303464303939616339663062656538633934666563623535633264366333366334393039220a7d",
    ),
    (
        "dpa:ssh:parse",
        "rfc4716-ed25519",
        &[("input_format", "rfc4716")],
        "2d2d2d2d20424547494e2053534832205055424c4943204b4559202d2d2d2d0a436f6d6d656e743a20227266634074657374220a4141414143334e7a6143316c5a4449314e544535414141414941414241674d454251594843416b4b0a4377774e4467385145524954464255574678675a47687363485234660a2d2d2d2d20454e442053534832205055424c4943204b4559202d2d2d2d0a",
        "7b0a202022616c676f726974686d223a20227373682d65643235353139222c0a20202262697473223a203235362c0a2020226669656c6473223a207b0a20202020227075626c69635f6b65795f686578223a202230303031303230333034303530363037303830393061306230633064306530663130313131323133313431353136313731383139316131623163316431653166220a20207d2c0a202022666f726d6174223a20225246432034373136202853534832205055424c4943204b455929222c0a202022636f6d6d656e74223a20227266634074657374222c0a20202266696e6765727072696e745f736861323536223a20225348413235363a5a6b41736c476a466955486447662f57554c387251766b6962345054765161745556304f5551536e634341222c0a202022626c6f625f686578223a2022303030303030306237333733363832643635363433323335333533313339303030303030323030303031303230333034303530363037303830393061306230633064306530663130313131323133313431353136313731383139316131623163316431653166220a7d",
    ),
    (
        "dpa:sm2:parse",
        "der",
        &[],
        "3059301306072a8648ce3d020106082a811ccf5501822d0342000408d77ae04c01cc4c1104360dd8af6b6f7df334283d7c1a6afd5652407b87bee5014e2a57c36c150d16324dc664e31e6432359609c4e79847a5b161c8c7364c8a",
        "7b0a202022616c676f726974686d5f6f6964223a2022312e322e3135362e31303139372e312e333031222c0a202022706f696e745f686578223a202230343038643737616530346330316363346331313034333630646438616636623666376466333334323833643763316136616664353635323430376238376265653530313465326135376333366331353064313633323464633636346533316536343332333539363039633465373938343761356231363163386337333634633861222c0a202022706f696e745f76616c6964223a20747275652c0a2020226b65795f74797065223a2022534d32220a7d0a",
    ),
    (
        "dpa:sm2:parse",
        "raw-der",
        &[("raw", "true")],
        "3059301306072a8648ce3d020106082a811ccf5501822d0342000408d77ae04c01cc4c1104360dd8af6b6f7df334283d7c1a6afd5652407b87bee5014e2a57c36c150d16324dc664e31e6432359609c4e79847a5b161c8c7364c8a",
        "3330353933303133303630373261383634386365336430323031303630383261383131636366353530313832326430333432303030343038643737616530346330316363346331313034333630646438616636623666376466333334323833643763316136616664353635323430376238376265653530313465326135376333366331353064313633323464633636346533316536343332333539363039633465373938343761356231363163386337333634633861",
    ),
    (
        "dpa:sm2:key:parse",
        "pkcs8-der",
        &[],
        "308187020100301306072a8648ce3d020106082a811ccf5501822d046d306b02010104204bb8df505722299592cbed4283b354a13ff5d3feeb3a0660c5bdf3c87c559499a1440342000408d77ae04c01cc4c1104360dd8af6b6f7df334283d7c1a6afd5652407b87bee5014e2a57c36c150d16324dc664e31e6432359609c4e79847a5b161c8c7364c8a",
        "7b0a202022666f726d6174223a2022706b637338222c0a202022616c676f726974686d5f6f6964223a2022312e322e3135362e31303139372e312e333031222c0a202022707269766174655f6b65795f686578223a202234626238646635303537323232393935393263626564343238336233353461313366663564336665656233613036363063356264663363383763353539343939222c0a2020227075626c69635f6b65795f706f696e74223a202230343038643737616530346330316363346331313034333630646438616636623666376466333334323833643763316136616664353635323430376238376265653530313465326135376333366331353064313633323464633636346533316536343332333539363039633465373938343761356231363163386337333634633861220a7d0a",
    ),
    (
        "dpa:sm2:key:parse",
        "sec1-der",
        &[],
        "307702010104204bb8df505722299592cbed4283b354a13ff5d3feeb3a0660c5bdf3c87c559499a00a06082a811ccf5501822da1440342000408d77ae04c01cc4c1104360dd8af6b6f7df334283d7c1a6afd5652407b87bee5014e2a57c36c150d16324dc664e31e6432359609c4e79847a5b161c8c7364c8a",
        "7b0a202022666f726d6174223a202273656331222c0a202022616c676f726974686d5f6f6964223a2022312e322e3135362e31303139372e312e333031222c0a202022707269766174655f6b65795f686578223a202234626238646635303537323232393935393263626564343238336233353461313366663564336665656233613036363063356264663363383763353539343939222c0a2020227075626c69635f6b65795f706f696e74223a202230343038643737616530346330316363346331313034333630646438616636623666376466333334323833643763316136616664353635323430376238376265653530313465326135376333366331353064313633323464633636346533316536343332333539363039633465373938343761356231363163386337333634633861220a7d0a",
    ),
];

const EXTRACT_VECTORS: &[Vector] = &[
    (
        "dpa:extract:strings",
        "default-min-4",
        &[],
        "0061626301616263647f68656c6c6f20776f726c64027879ff",
        "616263640a68656c6c6f20776f726c640a",
    ),
    (
        "dpa:extract:strings",
        "min-3",
        &[("min", "3")],
        "6162006162630061626364656600",
        "6162630a6162636465660a",
    ),
    (
        "dpa:extract:strings",
        "sort-unique-total",
        &[
            ("sort", "true"),
            ("unique", "true"),
            ("display_total", "true"),
        ],
        "7a7a7a7a0061616161007a7a7a7a006262",
        "546f74616c20666f756e643a20320a616161610a7a7a7a7a0a",
    ),
    (
        "dpa:extract:strings",
        "printable-space-and-punct",
        &[],
        "21210061206220630009",
        "61206220630a",
    ),
    (
        "dpa:extract:strings",
        "binary-only-empty",
        &[],
        "000102fffe",
        "",
    ),
    (
        "dpa:extract:urls",
        "trailing-punctuation",
        &[],
        "56697369742068747470733a2f2f6578616d706c652e636f6d2f613f623d312c20616e6420687474703a2f2f666f6f2e746573742f78292e20416c736f207777772e6578616d706c652e6f72672f706174682e",
        "68747470733a2f2f6578616d706c652e636f6d2f613f623d310a687474703a2f2f666f6f2e746573742f780a7777772e6578616d706c652e6f72672f706174680a",
    ),
    (
        "dpa:extract:urls",
        "scheme-variants-case",
        &[],
        "48545450533a2f2f4578616d706c652e434f4d2f58206674703a2f2f66696c65732e6578616d706c652e636f6d2f612e7478742077733a2f2f682f703f613d3126623d322366726167",
        "48545450533a2f2f4578616d706c652e434f4d2f580a6674703a2f2f66696c65732e6578616d706c652e636f6d2f612e7478740a77733a2f2f682f703f613d3126623d3223667261670a",
    ),
    (
        "dpa:extract:urls",
        "sort-unique-total",
        &[
            ("sort", "true"),
            ("unique", "true"),
            ("display_total", "true"),
        ],
        "687474703a2f2f622e7465737420687474703a2f2f612e7465737420687474703a2f2f622e74657374",
        "546f74616c20666f756e643a20320a687474703a2f2f612e746573740a687474703a2f2f622e746573740a",
    ),
    (
        "dpa:extract:urls",
        "no-scheme-not-matched",
        &[],
        "6578616d706c652e636f6d207777772e206f6b20687474703a2f2f",
        "",
    ),
    (
        "dpa:extract:urls",
        "stop-at-delimiters",
        &[],
        "3c68747470733a2f2f612e746573742f783e2c2022687474703a2f2f622e746573742f7922207777772e632e746573742f7a27",
        "68747470733a2f2f612e746573742f780a687474703a2f2f622e746573742f790a7777772e632e746573742f7a0a",
    ),
    (
        "dpa:extract:emails",
        "basic-valid-invalid",
        &[],
        "436f6e7461637420616c696365406578616d706c652e636f6d2c20626f622e736d6974682b746167407375622e6578616d706c652e636f2e756b3b20696e76616c6964407820616e64206140622e6320616e6420626164404078",
        "616c696365406578616d706c652e636f6d0a626f622e736d6974682b746167407375622e6578616d706c652e636f2e756b0a",
    ),
    (
        "dpa:extract:emails",
        "chars-case-trailing-dot",
        &[],
        "555345525f3125746573742d32406d61696c2d7365727665722e6578616d706c652e6f72672e207840792e696f",
        "555345525f3125746573742d32406d61696c2d7365727665722e6578616d706c652e6f72670a7840792e696f0a",
    ),
    (
        "dpa:extract:emails",
        "sort-unique-total",
        &[
            ("sort", "true"),
            ("unique", "true"),
            ("display_total", "true"),
        ],
        "6240782e636f6d206140792e636f6d206240782e636f6d",
        "546f74616c20666f756e643a20320a6140792e636f6d0a6240782e636f6d0a",
    ),
    (
        "dpa:extract:emails",
        "digits-subdomain",
        &[],
        "6140737562312e6578616d706c65322e636f6d",
        "6140737562312e6578616d706c65322e636f6d0a",
    ),
    (
        "dpa:extract:emails",
        "unicode-around",
        &[],
        "e4b8ade6968774657374406578616d706c652e636f6de38082",
        "74657374406578616d706c652e636f6d0a",
    ),
    (
        "dpa:extract:ips",
        "ipv4-valid-invalid",
        &[],
        "382e382e382e38203235362e312e312e312031302e302e302e31203139322e3136382e312e31203939392e322e332e34203137322e31362e352e34203137322e33322e302e31203132372e302e302e31203136392e3235342e312e31",
        "382e382e382e380a31302e302e302e310a3139322e3136382e312e310a3137322e31362e352e340a3137322e33322e302e310a3132372e302e302e310a3136392e3235342e312e310a",
    ),
    (
        "dpa:extract:ips",
        "remove-local",
        &[("remove_local", "true")],
        "382e382e382e38203235362e312e312e312031302e302e302e31203139322e3136382e312e31203939392e322e332e34203137322e31362e352e34203137322e33322e302e31203132372e302e302e31203136392e3235342e312e31",
        "382e382e382e380a3137322e33322e302e310a",
    ),
    (
        "dpa:extract:ips",
        "sort-unique-total-remove-local",
        &[
            ("remove_local", "true"),
            ("sort", "true"),
            ("unique", "true"),
            ("display_total", "true"),
        ],
        "382e382e382e3820312e312e312e3120382e382e382e382031302e302e302e31",
        "546f74616c20666f756e643a20320a312e312e312e310a382e382e382e380a",
    ),
    (
        "dpa:extract:ips",
        "ipv6-ignored-by-default",
        &[],
        "323030313a6462383a3a31203a3a3120666538303a3a20382e382e382e38",
        "382e382e382e380a",
    ),
    (
        "dpa:extract:ips",
        "ipv6-compressed-and-full",
        &[("ipv6", "true")],
        "323030313a6462383a3a31203a3a3120666538303a3a20382e382e382e38",
        "382e382e382e380a323030313a6462383a3a310a3a3a310a3a3a0a",
    ),
    (
        "dpa:extract:ips",
        "ipv6-nested-not-duplicated",
        &[("ipv6", "true")],
        "6d697820323030313a6462383a3a3220616e6420323030313a306462383a383561333a303030303a303030303a386132653a303337303a37333334",
        "323030313a6462383a3a320a323030313a306462383a383561333a303030303a303030303a386132653a303337303a373333340a",
    ),
    (
        "dpa:extract:ips",
        "local-range-boundaries",
        &[("remove_local", "true")],
        "3137322e31352e302e31203137322e33312e3235352e323535203137322e33322e302e31",
        "3137322e31352e302e310a3137322e33322e302e310a",
    ),
    (
        "dpa:extract:hashes",
        "all-known-lengths",
        &[],
        "64343164386364393866303062323034653938303039393865636638343237652064613339613365653565366234623064333235356266656639353630313839306166643830373039206431346130323863326133613262633934373631303262623238383233346334313561326230316638323865613632616335623365343266206533623063343432393866633163313439616662663463383939366662393234323761653431653436343962393334636134393539393162373835326238353520333862303630613735316163393633383463643933323765623162316533366132316664623731313134626530373433346330636337626636336636653164613237346564656266653736663635666264353161643266313438393862393562206366383365313335376565666238626466313534323835306436366438303037643632306534303530623537313564633833663461393231643336636539636534376430643133633564383566326230666638333138643238373765656332663633623933316264343734313761383161353338333237616639323764613365",
        "6434316438636439386630306232303465393830303939386563663834323765205b4d44352f4d44342f524950454d442d3132385d0a64613339613365653565366234623064333235356266656639353630313839306166643830373039205b5348412d312f524950454d442d3136305d0a6431346130323863326133613262633934373631303262623238383233346334313561326230316638323865613632616335623365343266205b5348412d3232342f534841332d3232342f424c414b4532732d3232345d0a65336230633434323938666331633134396166626634633839393666623932343237616534316534363439623933346361343935393931623738353262383535205b5348412d3235362f534841332d3235362f424c414b4532732d3235362f424c414b4532622d3235362f534d332f4b656363616b2d3235365d0a333862303630613735316163393633383463643933323765623162316533366132316664623731313134626530373433346330636337626636336636653164613237346564656266653736663635666264353161643266313438393862393562205b5348412d3338342f534841332d3338342f424c414b4532622d3338345d0a6366383365313335376565666238626466313534323835306436366438303037643632306534303530623537313564633833663461393231643336636539636534376430643133633564383566326230666638333138643238373765656332663633623933316264343734313761383161353338333237616639323764613365205b5348412d3531322f534841332d3531322f424c414b4532622d3531322f4b656363616b2d3531322f576869726c706f6f6c5d0a",
    ),
    (
        "dpa:extract:hashes",
        "length-32-only",
        &[("length", "32")],
        "65336230633434323938666331633134396166626634633839393666623932343237616534316534363439623933346361343935393931623738353262383535206434316438636439386630306232303465393830303939386563663834323765",
        "6434316438636439386630306232303465393830303939386563663834323765205b4d44352f4d44342f524950454d442d3132385d0a",
    ),
    (
        "dpa:extract:hashes",
        "uppercase-preserved",
        &[],
        "4434314438434439384630304232303445393830303939384543463834323745",
        "4434314438434439384630304232303445393830303939384543463834323745205b4d44352f4d44342f524950454d442d3132385d0a",
    ),
    (
        "dpa:extract:hashes",
        "sort-unique-total",
        &[
            ("sort", "true"),
            ("unique", "true"),
            ("display_total", "true"),
        ],
        "64343164386364393866303062323034653938303039393865636638343237652064343164386364393866303062323034653938303039393865636638343237652064613339613365653565366234623064333235356266656639353630313839306166643830373039",
        "546f74616c20666f756e643a20320a6434316438636439386630306232303465393830303939386563663834323765205b4d44352f4d44342f524950454d442d3132385d0a64613339613365653565366234623064333235356266656639353630313839306166643830373039205b5348412d312f524950454d442d3136305d0a",
    ),
    (
        "dpa:extract:hashes",
        "short-hex-not-matched",
        &[],
        "616263313233206465616462656566",
        "",
    ),
    (
        "dpa:extract:hashes",
        "length-0-all",
        &[("length", "0")],
        "6434316438636439386630306232303465393830303939386563663834323765",
        "6434316438636439386630306232303465393830303939386563663834323765205b4d44352f4d44342f524950454d442d3132385d0a",
    ),
    (
        "dpa:extract:domains",
        "basic-excludes-ip",
        &[],
        "6332206578616d706c652e636f6d20616e64207375622e746573742e6f726720616e64203139322e3136382e312e3120616e64206261642d686f73742e2e78",
        "6578616d706c652e636f6d0a7375622e746573742e6f72670a",
    ),
    (
        "dpa:extract:domains",
        "filter-file-exts",
        &[],
        "474554202f7374617469632f6170702e6a7320616e64207374796c652e63737320616e64206578616d706c652e636f6d20616e6420612e6d696e2e6a73",
        "6578616d706c652e636f6d0a",
    ),
    (
        "dpa:extract:domains",
        "filter-ext-disabled",
        &[("filter_ext_tlds", "false")],
        "6170702e6a73207374796c652e637373206578616d706c652e636f6d",
        "6170702e6a730a7374796c652e6373730a6578616d706c652e636f6d0a",
    ),
    (
        "dpa:extract:domains",
        "extra-tld-blacklist",
        &[("extra_tld_blacklist", "internal, corp")],
        "666f6f2e696e7465726e616c206261722e636f7270206578616d706c652e636f6d",
        "6578616d706c652e636f6d0a",
    ),
    (
        "dpa:extract:domains",
        "underscore-enabled",
        &[("underscore", "true")],
        "5f646d6172632e6578616d706c652e636f6d206d61696c2e5f646f6d61696e6b65792e6578616d706c652e6e6574",
        "5f646d6172632e6578616d706c652e636f6d0a6d61696c2e5f646f6d61696e6b65792e6578616d706c652e6e65740a",
    ),
    (
        "dpa:extract:domains",
        "underscore-disabled",
        &[],
        "5f646d6172632e6578616d706c652e636f6d",
        "",
    ),
    (
        "dpa:extract:domains",
        "sort-unique-total",
        &[
            ("sort", "true"),
            ("unique", "true"),
            ("display_total", "true"),
        ],
        "622e6578616d706c652e636f6d20612e6578616d706c652e636f6d20622e6578616d706c652e636f6d",
        "546f74616c20666f756e643a20320a612e6578616d706c652e636f6d0a622e6578616d706c652e636f6d0a",
    ),
    (
        "dpa:extract:domains",
        "uppercase-punct-invalid-label",
        &[],
        "4578616d706c652e434f4d2e206261642d2e636f6d20676f6f642e636f6d",
        "4578616d706c652e434f4d0a676f6f642e636f6d0a",
    ),
    (
        "dpa:extract:mac",
        "three-notations",
        &[],
        "613a622030303a31413a32423a33433a34443a354520646173682036362d37372d38382d39392d41412d424220636973636f20303031312e323233332e34343535206261642030303a30303a30303a30303a30303a3030",
        "30303a31413a32423a33433a34443a35450a36362d37372d38382d39392d41412d42420a303031312e323233332e343435350a",
    ),
    (
        "dpa:extract:mac",
        "reject-all-ff",
        &[],
        "66663a66663a66663a66663a66663a66662046462d46462d46462d46462d46462d464620666666662e666666662e666666662061613a62623a63633a64643a65653a6666",
        "61613a62623a63633a64643a65653a66660a",
    ),
    (
        "dpa:extract:mac",
        "punctuation-trim",
        &[],
        "61613a62623a63633a64643a65653a66662c2031312d32322d33332d34342d35352d36362e",
        "61613a62623a63633a64643a65653a66660a31312d32322d33332d34342d35352d36360a",
    ),
    (
        "dpa:extract:mac",
        "sort-unique-total",
        &[
            ("sort", "true"),
            ("unique", "true"),
            ("display_total", "true"),
        ],
        "31313a32323a33333a34343a35353a36362061613a62623a63633a64643a65653a66662031313a32323a33333a34343a35353a3636",
        "546f74616c20666f756e643a20320a31313a32323a33333a34343a35353a36360a61613a62623a63633a64643a65653a66660a",
    ),
    (
        "dpa:extract:mac",
        "short-or-mixed-invalid",
        &[],
        "61613a62623a63633a64643a65652061613a62622d63633a64643a65653a666620616162622e636364642e6565",
        "",
    ),
    (
        "dpa:extract:dates",
        "valid-invalid-leap",
        &[],
        "69736f20323032342d30322d3239206f6b2c2062616420323032332d30322d32392c206c65617020323030302d30322d32392c2063656e7475727920313930302d30322d32392c20736c6173682033312f31322f323032342c20646f742030312e30312e323032352c206a756e6b2039392f39392f39393939",
        "323032342d30322d32390a323030302d30322d32390a33312f31322f323032340a30312e30312e323032350a",
    ),
    (
        "dpa:extract:dates",
        "day-first-only",
        &[],
        "30312f30322f323032342030382f31332f323032332031332f30382f32303233",
        "30312f30322f323032340a31332f30382f323032330a",
    ),
    (
        "dpa:extract:dates",
        "single-digit-parts",
        &[],
        "323032342d342d3520312f322f3230323420312e322e32303235",
        "323032342d342d350a312f322f323032340a312e322e323032350a",
    ),
    (
        "dpa:extract:dates",
        "sort-unique-total",
        &[
            ("sort", "true"),
            ("unique", "true"),
            ("display_total", "true"),
        ],
        "323032342d30312d303220323032332d30312d303120323032342d30312d3032",
        "546f74616c20666f756e643a20320a323032332d30312d30310a323032342d30312d30320a",
    ),
    (
        "dpa:extract:dates",
        "all-invalid-ranges",
        &[],
        "323032342d30302d313020323032342d31322d30302033312e30342e323032342032392e30322e31393030",
        "",
    ),
    (
        "dpa:extract:dates",
        "sentence-punctuation",
        &[],
        "28323032342d30352d3036292c2030372f30382f323032343b20656e642e",
        "323032342d30352d30360a30372f30382f323032340a",
    ),
    (
        "dpa:extract:dates",
        "compact-digit-not-matched",
        &[],
        "323032343031303120323032342d312d31",
        "323032342d312d310a",
    ),
];

#[test]
fn extract_golden_vectors_match_engine() {
    check_vectors("extract", EXTRACT_VECTORS);
}

#[test]
fn extract_golden_vectors_are_unique_and_reference_known_ops() {
    check_unique(EXTRACT_VECTORS);
}

#[test]
fn every_extract_op_has_a_golden_vector() {
    check_coverage("extract", &covered_ops(EXTRACT_VECTORS));
}

#[test]
fn analyze_golden_vectors_match_engine() {
    check_vectors("analyze", ANALYZE_VECTORS);
}

#[test]
fn analyze_golden_vectors_are_unique_and_reference_known_ops() {
    check_unique(ANALYZE_VECTORS);
}

#[test]
fn every_analyze_op_has_a_golden_vector() {
    check_coverage("analyze", &covered_ops(ANALYZE_VECTORS));
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|_| panic!("bad hex: {s}")))
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn args_map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn stream_run(op: &ops::Op, op_args: &HashMap<String, String>, input: &[u8]) -> Vec<u8> {
    let factory = op.stream.as_ref().expect("checked by caller");
    let mid = input.len() / 2;
    let mut handler = factory(op_args)
        .expect("stream handler")
        .expect("built-in op must provide a streaming handler");
    let mut out = Vec::new();
    out.extend(handler.write(&input[..mid]).expect("stream write 1"));
    out.extend(handler.write(&[]).expect("stream write empty"));
    out.extend(handler.write(&input[mid..]).expect("stream write 2"));
    out.extend(handler.finish().expect("stream finish"));
    out
}

fn check_vectors(category: &str, vectors: &[Vector]) {
    let mut failures = Vec::new();
    for &(name, label, args, input_hex, expected_hex) in vectors {
        let op = ops::find_op(name).unwrap_or_else(|| panic!("{name} not registered"));
        assert_eq!(
            op.category, category,
            "{name} is not in the {category} category"
        );
        let input = hex_decode(input_hex);
        let op_args = args_map(args);
        let expected = hex_decode(expected_hex);

        match (op.run)(&input, &op_args) {
            Ok(got) => {
                if got != expected {
                    failures.push(format!(
                        "{name} [{label}] in-memory: expected {expected_hex}, got {}",
                        hex_encode(&got)
                    ));
                }
            }
            Err(err) => failures.push(format!("{name} [{label}] in-memory error: {err}")),
        }

        if op.stream.is_some() {
            let got = stream_run(op, &op_args, &input);
            if got != expected {
                failures.push(format!(
                    "{name} [{label}] streaming: expected {expected_hex}, got {}",
                    hex_encode(&got)
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} golden vector(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn check_unique(vectors: &[Vector]) {
    let mut seen = HashSet::new();
    for &(name, label, ..) in vectors {
        assert!(
            ops::find_op(name).is_some(),
            "vector references unknown op {name}"
        );
        assert!(
            seen.insert((name, label)),
            "duplicate vector {name} [{label}]"
        );
    }
}

fn check_coverage(category: &str, covered: &[&str]) {
    let covered: HashSet<&str> = covered.iter().copied().collect();
    let category_ops: HashSet<&str> = ops::all_ops()
        .into_iter()
        .filter(|op| op.category == category)
        .map(|op| op.name.as_str())
        .collect();
    let missing: Vec<&str> = category_ops.difference(&covered).copied().collect();
    let stale: Vec<&str> = covered.difference(&category_ops).copied().collect();
    assert!(
        missing.is_empty(),
        "{category} ops without test coverage ({}): {missing:?}",
        missing.len()
    );
    assert!(
        stale.is_empty(),
        "{category} coverage lists unknown ops: {stale:?}"
    );
}

fn covered_ops(vectors: &[Vector]) -> Vec<&str> {
    let mut ops: Vec<&str> = vectors.iter().map(|&(name, ..)| name).collect();
    ops.sort_unstable();
    ops.dedup();
    ops
}

fn run_text(name: &str, args: &[(&str, &str)], input: &[u8]) -> String {
    let op = ops::find_op(name).unwrap_or_else(|| panic!("{name} not registered"));
    let out = (op.run)(input, &args_map(args)).unwrap_or_else(|e| panic!("{name} failed: {e}"));
    String::from_utf8(out).unwrap_or_else(|e| panic!("{name} output is not UTF-8: {e}"))
}

#[test]
fn hash_golden_vectors_match_engine() {
    check_vectors("hash", HASH_VECTORS);
}

#[test]
fn hash_golden_vectors_are_unique_and_reference_known_ops() {
    check_unique(HASH_VECTORS);
}

#[test]
fn every_hash_op_has_a_golden_vector() {
    check_coverage("hash", &covered_ops(HASH_VECTORS));
}

#[test]
fn generate_golden_vectors_match_engine() {
    check_vectors("generate", GENERATE_VECTORS);
}

#[test]
fn generate_golden_vectors_are_unique_and_reference_known_ops() {
    check_unique(GENERATE_VECTORS);
}

/// Generate ops covered by property assertions below instead of a fixed
/// vector (their output depends on randomness or the wall clock).
const GENERATE_PROPERTY_COVERED: &[&str] = &[
    "dpa:filetime",
    "dpa:prime",
    "dpa:random",
    "dpa:random:hex",
    "dpa:timestamp",
    "dpa:uuid",
];

#[test]
fn every_generate_op_is_covered() {
    let mut covered = covered_ops(GENERATE_VECTORS);
    covered.extend_from_slice(GENERATE_PROPERTY_COVERED);
    check_coverage("generate", &covered);
}

#[test]
fn generate_random_ops_respect_shape_and_bounds() {
    let op = ops::find_op("dpa:random").unwrap();
    let default_out = (op.run)(b"", &args_map(&[])).unwrap();
    assert_eq!(default_out.len(), 16);
    let out32 = (op.run)(b"", &args_map(&[("bytes", "32")])).unwrap();
    assert_eq!(out32.len(), 32);
    assert!((op.run)(b"", &args_map(&[("bytes", "0")])).is_err());
    assert!((op.run)(b"", &args_map(&[("bytes", "1000001")])).is_err());
    assert!((op.run)(b"", &args_map(&[("bytes", "abc")])).is_err());

    let hex_default = run_text("dpa:random:hex", &[], b"");
    assert_eq!(hex_default.len(), 32);
    assert!(
        hex_default
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    let hex8 = run_text("dpa:random:hex", &[("bytes", "8")], b"");
    assert_eq!(hex8.len(), 16);
}

fn uuid_shape_ok(s: &str, version: char) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && s.chars().nth(14) == Some(version)
        && matches!(s.chars().nth(19), Some('8' | '9' | 'a' | 'b'))
        && b.iter()
            .enumerate()
            .all(|(i, c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

#[test]
fn generate_uuid_versions_have_rfc4122_shape() {
    let name = "dpa:uuid";
    let v4 = run_text(name, &[], b"");
    assert!(uuid_shape_ok(&v4, '4'), "{name} default not UUIDv4: {v4}");
    let v4_arg = run_text(name, &[("version", "4")], b"");
    assert!(
        uuid_shape_ok(&v4_arg, '4'),
        "{name} version=4 bad: {v4_arg}"
    );
    let v1 = run_text(name, &[("version", "1")], b"");
    assert!(uuid_shape_ok(&v1, '1'), "{name} version=1 bad: {v1}");
    // v3/v5 require both namespace and name.
    let op = ops::find_op("dpa:uuid").unwrap();
    assert!((op.run)(b"", &args_map(&[("version", "3")])).is_err());
    assert!((op.run)(b"", &args_map(&[("version", "5"), ("namespace", "dns")])).is_err());
}

#[test]
fn generate_time_ops_return_expected_units() {
    let s: u128 = run_text("dpa:timestamp", &[], b"").parse().unwrap();
    let ms: u128 = run_text("dpa:timestamp", &[("unit", "ms")], b"")
        .parse()
        .unwrap();
    let us: u128 = run_text("dpa:timestamp", &[("unit", "us")], b"")
        .parse()
        .unwrap();
    let ns: u128 = run_text("dpa:timestamp", &[("unit", "ns")], b"")
        .parse()
        .unwrap();
    assert!(s > 1_700_000_000, "timestamp seconds too small: {s}");
    assert!(ms / 1000 >= s && us / 1_000_000 >= s && ns / 1_000_000_000 >= s);
    let op = ops::find_op("dpa:timestamp").unwrap();
    assert!((op.run)(b"", &args_map(&[("unit", "fortnight")])).is_err());

    let ft_hex = run_text("dpa:filetime", &[], b"");
    assert_eq!(ft_hex.len(), 16);
    assert!(ft_hex.bytes().all(|b| b.is_ascii_hexdigit()));
    let ft_dec: u64 = run_text("dpa:filetime", &[("format", "dec")], b"")
        .parse()
        .unwrap();
    assert!(ft_dec > 116_444_736_000_000_000);
}

#[test]
fn generate_prime_respects_bit_length_and_format() {
    let dec = run_text("dpa:prime", &[("bits", "64"), ("rounds", "4")], b"");
    assert!(
        dec.bytes().all(|b| b.is_ascii_digit()),
        "not decimal: {dec}"
    );
    let n: u128 = dec.parse().unwrap();
    assert_eq!(128 - n.leading_zeros(), 64);
    assert!(n % 2 == 1);

    let hex = run_text(
        "dpa:prime",
        &[("bits", "64"), ("rounds", "4"), ("format", "hex")],
        b"",
    );
    assert!(hex.starts_with("0x"), "missing 0x prefix: {hex}");
    assert_eq!(hex.len(), 18);
    let h = u128::from_str_radix(&hex[2..], 16).unwrap();
    assert_eq!(128 - h.leading_zeros(), 64);
    assert!(h % 2 == 1);

    let op = ops::find_op("dpa:prime").unwrap();
    assert!((op.run)(b"", &args_map(&[("bits", "32")])).is_err());
    assert!((op.run)(b"", &args_map(&[("bits", "64"), ("format", "octal")])).is_err());
}

#[test]
fn generate_keyless_otp_prints_secret_uri_and_code() {
    for (name, scheme) in [
        ("dpa:hotp", "otpauth://hotp/"),
        ("dpa:totp", "otpauth://totp/"),
    ] {
        let text = run_text(name, &[], b"");
        let secret = text
            .lines()
            .find_map(|l| l.strip_prefix("secret: "))
            .unwrap_or_else(|| panic!("{name} missing secret line: {text}"));
        assert_eq!(
            secret.len(),
            32,
            "{name} secret not 20-byte base32: {secret}"
        );
        assert!(
            secret
                .bytes()
                .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)),
            "{name} secret not base32: {secret}"
        );
        assert!(
            text.lines().any(|l| l.starts_with(scheme)),
            "{name} missing {scheme} URI: {text}"
        );
        let code = text
            .lines()
            .find_map(|l| l.strip_prefix("code: "))
            .unwrap_or_else(|| panic!("{name} missing code line: {text}"));
        assert_eq!(code.len(), 6);
        assert!(code.bytes().all(|b| b.is_ascii_digit()));
    }
}
