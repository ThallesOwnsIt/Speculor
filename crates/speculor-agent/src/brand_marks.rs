//! The speculor mark in the terminal, from the approved brand sheet (v1.0):
//! each line with one class per character: 1 the stroke's core (paper),
//! 2 its edge (trace), 4 the accent (signal: the name and the cursor). The
//! name's sequence is fixed by the sheet; never edit these by hand.

/// Mini, 22 x 6: help, logs, narrow terminals (24 to 79 columns).
pub const MINI: &[(&str, &str)] = &[
    ("sPECULo    cULORSPECu", "2111112    2111111112"),
    ("CU        lORs     OR", "11        2112     11"),
    ("OR       rSPe      PE", "11       2112      11"),
    ("PE      pECu       UL", "11      2112       11"),
    ("UL     cULo        RS", "11     2112        11"),
    ("rSPECULORs    lORSPEc", "2111111112    2111112"),
];

/// Banner, 72 x 9: --version.
pub const BANNER: &[(&str, &str)] = &[
    (
        "sPECULORSPECULOr                         pECULORSPECULORSPECULORSPECULo",
        "2111111111111112                         211111111111111111111111111112",
    ),
    (
        "CULo                                   eCULo                       oRSP",
        "1112                                   21112                       2111",
    ),
    (
        "ORS                                  cULOr                          ECU",
        "111                                  21112                          111",
    ),
    (
        "PEC                                                                 LOR",
        "111                                                                 111",
    ),
    (
        "ULO                             speculor                            SPE",
        "111                             44444444                            111",
    ),
    (
        "RSP                            oR                                   CUL",
        "111                            21                                   111",
    ),
    (
        "ECU                          rSPEc                                  ORS",
        "111                          21112                                  111",
    ),
    (
        "LORs                       sPECu                                   sPEC",
        "1112                       21112                                   2111",
    ),
    (
        "sPECULORSPECULORSPECULORSPECUl                       \u{2588} rSPECULORSPECULo",
        "211111111111111111111111111112                       4 2111111111111112",
    ),
];

/// Fetch, 46 x 15: wide terminals (80 columns and more).
pub const FETCH: &[(&str, &str)] = &[
    (
        " pECULORSPECUL            eCULORSPECULORSPECu",
        " 2111111111111            2111111111111111112",
    ),
    (
        "cULORspeculors           uLORspeculorspecULORs",
        "21111222222222           211122222222222211112",
    ),
    (
        "ORSP                    oRSPe             SPEC",
        "1111                    21112             1111",
    ),
    (
        "PECU                    PECU              CULO",
        "1111                    1111              1111",
    ),
    (
        "ULOR                   cULOr              ORSP",
        "1111                   21112              1111",
    ),
    (
        "RSPE                  lORSp               PECU",
        "1111                  21112               1111",
    ),
    (
        "ECUL                 rSPEc                ULOR",
        "1111                 21112                1111",
    ),
    (
        "LORS                 ECUL                 RSPE",
        "1111                 1111                 1111",
    ),
    (
        "SPEC                uLORs                 ECUL",
        "1111                21112                 1111",
    ),
    (
        "CULO               oRSPe                  LORS",
        "1111               21112                  1111",
    ),
    (
        "ORSP              sPECu                   SPEC",
        "1111              21112                   1111",
    ),
    (
        "PECU              CULO                    CULO",
        "1111              1111                    1111",
    ),
    (
        "ULOR             lORSp                    ORSP",
        "1111             21112                    1111",
    ),
    (
        "rSPECulorspeculorSPEc           rspeculorSPECu",
        "211112222222222221112           22222222211112",
    ),
    (
        " cULORSPECULORSPECUl          \u{2588} ECULORSPECULo",
        " 2111111111111111112          4 1111111111112",
    ),
];
