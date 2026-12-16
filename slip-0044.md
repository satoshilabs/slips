# SLIP-0044 : Registered coin types for BIP-0044

```
Number:  SLIP-0044
Title:   Registered coin types for BIP-0044
Type:    Standard
Status:  Active
Authors: Pavol Rusnak <stick@satoshilabs.com>
         Marek Palatinus <slush@satoshilabs.com>
Created: 2014-07-09
```

## Abstract

BIP-0044 defines a logical hierarchy for deterministic wallets.
Level 2 of the hierarchy describes a coin type in use.

## Motivation

BIP repository does not want to deal with assigning the values for various
coin types different than Bitcoin so we propose this SLIP to become such body.

## Registering a coin type

A coin type is registered by opening a pull request that adds a row to the table of [registered coin types](#registered-coin-types). If the coin type already appears in the table with an empty symbol and an empty coin name, then the pull request fills in that row instead.

The key words "MUST", "MUST NOT", "SHOULD" and "SHOULD NOT" in this section are to be interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119). A rule stated with MUST or MUST NOT admits no exceptions. A rule stated with SHOULD or SHOULD NOT may be deviated from only if there is no viable way of following it. It is at the discretion of the reviewer whether the deviation is justified. For example, a symbol exceeding 4 characters is justified if all viable shorter abbreviations of the coin name are registered already.

Pull request:

- There MUST be a wallet implementing BIP-0044 for the coin, and the pull request description MUST contain a link to its implementation.
- The pull request MUST NOT remove any row of the table. A coin type that is no longer in use is marked by changing its coin name to `*deprecated*`.
- The pull request MUST NOT modify any existing row of the table, other than filling in a row with an empty symbol and an empty coin name, unless the change is requested by the party that registered the coin type. The pull request description MUST then explain the change.
- If the pull request deviates from a SHOULD or SHOULD NOT rule, then the pull request description MUST explain why there is no viable way of following the rule.

Coin type:

- The coin type MUST be a decimal integer between 0 and 2147483647 (`0x7fffffff`) without leading zeros.
- The coin type MUST NOT be registered already.
- The table MUST remain sorted by coin type.

Symbol:

- The symbol SHOULD consist of 3 or 4 characters, and its letters SHOULD be upper-case. It MUST consist of ASCII letters and digits only, and it MUST NOT be shorter than 2 characters or longer than 6 characters.
- The symbol MUST NOT be equal to the symbol of another coin type, ignoring case.

Coin name:

- The coin name MUST NOT be empty, and it SHOULD consist of ASCII characters only.
- The coin name SHOULD NOT be equal to the name of another coin type after removing spaces, punctuation and parenthesized parts, e.g. "Bit-Coin (next gen)" and "Bitcoin". It MUST NOT be equal to the name of another coin type, ignoring case.
- The coin name SHOULD NOT be longer than 33 characters.

Formatting:

- The coin name MUST NOT contain any whitespace characters other than single spaces.
- The row SHOULD be formatted like the other rows, with a single space after each pipe and each cell padded with spaces to the width of its column.

Commits:

- The subject of every commit that changes this document MUST start with `slip-0044:` followed by a space. If the commit also changes other files, then the subject MAY start with `multi:` instead.
- If the commit adds a coin type, then the subject SHOULD read `slip-0044: add <coin name> (<symbol>)`, e.g. `slip-0044: add Bitcoin (BTC)`, or simply `slip-0044: add <coin name>` if the coin has no symbol.

## Registered coin types

These are the registered coin types for usage in level 2 of BIP44 described in chapter "Coin type".

All these constants are used as hardened derivation.

The hardened path component for coin type `n` is computed as `0x80000000 + n`.

| Coin type  | Symbol  | Coin name                         |
| ---------- | ------- | --------------------------------- |
| 0          | BTC     | Bitcoin                           |
| 1          |         | Testnet (all coins)               |
| 2          | LTC     | Litecoin                          |
| 3          | DOGE    | Dogecoin                          |
| 4          | RDD     | Reddcoin                          |
| 5          | DASH    | Dash                              |
| 6          | PPC     | Peercoin                          |
| 7          | NMC     | Namecoin                          |
| 8          | FTC     | Feathercoin                       |
| 9          | XCP     | Counterparty                      |
| 10         | BLK     | Blackcoin                         |
| 11         | NSR     | NuShares                          |
| 12         | NBT     | NuBits                            |
| 13         | MZC     | Mazacoin                          |
| 14         | VIA     | Viacoin                           |
| 15         | XCH     | ClearingHouse                     |
| 16         | RBY     | Rubycoin                          |
| 17         | GRS     | Groestlcoin                       |
| 18         | DGC     | Digitalcoin                       |
| 19         | CCN     | Cannacoin                         |
| 20         | DGB     | DigiByte                          |
| 21         |         | Open Assets                       |
| 22         | MONA    | Monacoin                          |
| 23         | CLAM    | Clams                             |
| 24         | XPM     | Primecoin                         |
| 25         | NEOS    | Neoscoin                          |
| 26         | JBS     | Jumbucks                          |
| 27         | ZRC     | ziftrCOIN                         |
| 28         | VTC     | Vertcoin                          |
| 29         | NXT     | NXT                               |
| 30         | BURST   | Burst                             |
| 31         | MUE     | MonetaryUnit                      |
| 32         | ZOOM    | Zoom                              |
| 33         | VASH    | Virtual Cash                      |
| 34         | CDN     | Canada eCoin                      |
| 35         | SDC     | ShadowCash                        |
| 36         | PKB     | ParkByte                          |
| 37         | PND     | Pandacoin                         |
| 38         | START   | StartCOIN                         |
| 39         | MOIN    | MOIN                              |
| 40         | EXP     | Expanse                           |
| 41         | EMC2    | Einsteinium                       |
| 42         | DCR     | Decred                            |
| 43         | XEM     | NEM                               |
| 44         | PART    | Particl                           |
| 45         | ARG     | Argentum (dead)                   |
| 46         |         | Libertas                          |
| 47         |         | Posw coin                         |
| 48         | SHR     | Shreeji                           |
| 49         | GCR     | Global Currency Reserve (GCRcoin) |
| 50         | NVC     | Novacoin                          |
| 51         | AC      | Asiacoin                          |
| 52         | BTCD    | BitcoinDark                       |
| 53         | DOPE    | Dopecoin                          |
| 54         | TPC     | Templecoin                        |
| 55         | AIB     | AIB                               |
| 56         | EDRC    | EDRCoin                           |
| 57         | SYS     | Syscoin                           |
| 58         | SLR     | Solarcoin                         |
| 59         | SMLY    | Smileycoin                        |
| 60         | ETH     | Ether                             |
| 61         | ETC     | Ether Classic                     |
| 62         | PSB     | Pesobit                           |
| 63         | LDCN    | Landcoin (dead)                   |
| 64         |         | Open Chain                        |
| 65         | XBC     | Bitcoinplus                       |
| 66         | IOP     | Internet of People                |
| 67         | NXS     | Nexus                             |
| 68         | INSN    | InsaneCoin                        |
| 69         | OK      | OKCash                            |
| 70         | BRIT    | BritCoin                          |
| 71         | CMP     | Compcoin                          |
| 72         | CRW     | Crown                             |
| 73         | BELA    | BelaCoin                          |
| 74         | ICX     | ICON                              |
| 75         | FJC     | FujiCoin                          |
| 76         | MIX     | MIX                               |
| 77         | XVG     | Verge Currency                    |
| 78         | EFL     | Electronic Gulden                 |
| 79         | CLUB    | ClubCoin                          |
| 80         | RICHX   | RichCoin                          |
| 81         | POT     | Potcoin                           |
| 82         | QRK     | Quarkcoin                         |
| 83         | TRC     | Terracoin                         |
| 84         | GRC     | Gridcoin                          |
| 85         | AUR     | Auroracoin                        |
| 86         | IXC     | IXCoin                            |
| 87         | NLG     | Gulden                            |
| 88         | BITB    | BitBean                           |
| 89         | BTA     | Bata                              |
| 90         | XMY     | Myriadcoin                        |
| 91         | BSD     | BitSend                           |
| 92         | UNO     | Unobtanium                        |
| 93         | MTR     | MasterTrader                      |
| 94         | GB      | GoldBlocks                        |
| 95         | SHM     | Saham                             |
| 96         | CRX     | Chronos                           |
| 97         | BIQ     | Ubiquoin                          |
| 98         | EVO     | Evotion                           |
| 99         | STO     | SaveTheOcean                      |
| 100        | BIGUP   | BigUp                             |
| 101        | GAME    | GameCredits                       |
| 102        | DLC     | Dollarcoins                       |
| 103        | ZYD     | Zayedcoin                         |
| 104        | DBIC    | Dubaicoin                         |
| 105        | STRAT   | Stratis                           |
| 106        | SH      | Shilling                          |
| 107        | MARS    | MarsCoin                          |
| 108        | UBQ     | Ubiq                              |
| 109        | PTC     | Pesetacoin                        |
| 110        | NRO     | Neurocoin                         |
| 111        | ARK     | ARK                               |
| 112        | USC     | UltimateSecureCashMain            |
| 113        | THC     | Hempcoin                          |
| 114        | LINX    | Linx                              |
| 115        | ECN     | Ecoin                             |
| 116        | DNR     | Denarius                          |
| 117        | PINK    | Pinkcoin                          |
| 118        | ATOM    | Atom                              |
| 119        | PIVX    | Pivx                              |
| 120        | FLASH   | Flashcoin                         |
| 121        | ZEN     | Zencash                           |
| 122        | PUT     | Putincoin                         |
| 123        | ZNY     | BitZeny                           |
| 124        | UNIFY   | Unify                             |
| 125        | XST     | StealthCoin                       |
| 126        | BRK     | Breakout Coin                     |
| 127        | VC      | Vcash                             |
| 128        | XMR     | Monero                            |
| 129        | VOX     | Voxels                            |
| 130        | NAV     | NavCoin                           |
| 131        | FCT     | Factom Factoids                   |
| 132        | EC      | Factom Entry Credits              |
| 133        | ZEC     | Zcash                             |
| 134        | LSK     | Lisk                              |
| 135        | STEEM   | Steem                             |
| 136        | XZC     | ZCoin                             |
| 137        | RBTC    | Rootstock                         |
| 138        |         | Giftblock                         |
| 139        | RPT     | RealPointCoin                     |
| 140        | LBC     | LBRY Credits                      |
| 141        | KMD     | Komodo                            |
| 142        | BSQ     | bisq Token                        |
| 143        | RIC     | Riecoin                           |
| 144        | XRP     | XRP                               |
| 145        | BCH     | Bitcoin Cash                      |
| 146        | NEBL    | Neblio                            |
| 147        | ZCL     | ZClassic                          |
| 148        | XLM     | Stellar Lumens                    |
| 149        | NLC2    | NoLimitCoin2                      |
| 150        | WHL     | WhaleCoin                         |
| 151        | ERC     | EuropeCoin                        |
| 152        | DMD     | Diamond                           |
| 153        | BTM     | Bytom                             |
| 154        | BIO     | Biocoin                           |
| 155        | XWCC    | Whitecoin Classic                 |
| 156        | BTG     | Bitcoin Gold                      |
| 157        | BTC2X   | Bitcoin 2x                        |
| 158        | SSN     | SuperSkynet                       |
| 159        | TOA     | TOACoin                           |
| 160        | BTX     | Bitcore                           |
| 161        | ACC     | Adcoin                            |
| 162        | BCO     | Bridgecoin                        |
| 163        | ELLA    | Ellaism                           |
| 164        | PIRL    | Pirl                              |
| 165        | XNO     | Nano                              |
| 166        | VIVO    | Vivo                              |
| 167        | FRST    | Firstcoin                         |
| 168        | HNC     | Helleniccoin                      |
| 169        | BUZZ    | BUZZ                              |
| 170        | MBRS    | Ember                             |
| 171        | HC      | Hcash                             |
| 172        | HTML    | HTMLCOIN                          |
| 173        | ODN     | Obsidian                          |
| 174        | ONX     | OnixCoin                          |
| 175        | RVN     | Ravencoin                         |
| 176        | GBX     | GoByte                            |
| 177        | BTCZ    | BitcoinZ                          |
| 178        | POA     | Poa                               |
| 179        | NYC     | NewYorkCoin                       |
| 180        | MXT     | MarteXcoin                        |
| 181        | WC      | Wincoin                           |
| 182        | MNX     | Minexcoin                         |
| 183        | BTCP    | Bitcoin Private                   |
| 184        | MUSIC   | Musicoin                          |
| 185        | BCA     | Bitcoin Atom                      |
| 186        | CRAVE   | Crave                             |
| 187        | STAK    | STRAKS                            |
| 188        | WBTC    | World Bitcoin                     |
| 189        | LCH     | LiteCash                          |
| 190        | EXCL    | ExclusiveCoin                     |
| 191        | LYNX    | Lynx                              |
| 192        | LCC     | LitecoinCash                      |
| 193        | XFE     | Feirm                             |
| 194        | EOS     | EOS                               |
| 195        | TRX     | Tron                              |
| 196        | KOBO    | Kobocoin                          |
| 197        | HUSH    | HUSH                              |
| 198        | BAN     | Banano                            |
| 199        | ETF     | ETF                               |
| 200        | OMNI    | Omni                              |
| 201        | BIFI    | BitcoinFile                       |
| 202        | UFO     | Uniform Fiscal Object             |
| 203        | CNMC    | Cryptonodes                       |
| 204        | BCN     | Bytecoin                          |
| 205        | RIN     | Ringo                             |
| 206        | ATP     | Alaya                             |
| 207        | EVT     | everiToken                        |
| 208        | ATN     | ATN                               |
| 209        | BIS     | Bismuth                           |
| 210        | NEET    | NEETCOIN                          |
| 211        | BOPO    | BopoChain                         |
| 212        | OOT     | Utrum                             |
| 213        | ALIAS   | Alias                             |
| 214        | MONK    | Monkey Project                    |
| 215        | BOXY    | BoxyCoin                          |
| 216        | FLO     | Flo                               |
| 217        | MEC     | Megacoin                          |
| 218        | BTDX    | BitCloud                          |
| 219        | XAX     | Artax                             |
| 220        | ANON    | ANON                              |
| 221        | LTZ     | LitecoinZ                         |
| 222        | BITG    | Bitcoin Green                     |
| 223        | ICP     | Internet Computer (DFINITY)       |
| 224        | SMART   | Smartcash                         |
| 225        | XUEZ    | XUEZ                              |
| 226        | HLM     | Helium                            |
| 227        | WEB     | Webchain                          |
| 228        | ACM     | Actinium                          |
| 229        | NOS     | NOS Stable Coins                  |
| 230        | BITC    | BitCash                           |
| 231        | HTH     | Help The Homeless Coin            |
| 232        | TZC     | Trezarcoin                        |
| 233        | VAR     | Varda                             |
| 234        | IOV     | IOV                               |
| 235        | FIO     | FIO                               |
| 236        | BSV     | BitcoinSV                         |
| 237        | DXN     | DEXON                             |
| 238        | QRL     | Quantum Resistant Ledger          |
| 239        | PCX     | ChainX                            |
| 240        | LOKI    | Loki                              |
| 241        |         | Imagewallet                       |
| 242        | NIM     | Nimiq                             |
| 243        | SOV     | Sovereign Coin                    |
| 244        | JCT     | Jibital Coin                      |
| 245        | SLP     | Simple Ledger Protocol            |
| 246        | EWT     | Energy Web                        |
| 247        | UC      | Ulord                             |
| 248        | EXOS    | EXOS                              |
| 249        | ECA     | Electra                           |
| 250        | SOOM    | Soom                              |
| 251        | XRD     | Redstone                          |
| 252        | FREE    | FreeCoin                          |
| 253        | NPW     | NewPowerCoin                      |
| 254        | BST     | BlockStamp                        |
| 255        |         | SmartHoldem                       |
| 256        | NANO    | Bitcoin Nano                      |
| 257        | BTCC    | Bitcoin Core                      |
| 258        |         | Zen Protocol                      |
| 259        | ZEST    | Zest                              |
| 260        | ABT     | ArcBlock                          |
| 261        | PION    | Pion                              |
| 262        | DT3     | DreamTeam3                        |
| 263        | ZBUX    | Zbux                              |
| 264        | KPL     | Kepler                            |
| 265        | TPAY    | TokenPay                          |
| 266        | ZILLA   | ChainZilla                        |
| 267        | ANK     | Anker                             |
| 268        | BCC     | BCChain                           |
| 269        | HPB     | HPB                               |
| 270        | ONE     | ONE                               |
| 271        | SBC     | SBC                               |
| 272        | IPC     | IPChain                           |
| 273        | DMTC    | Dominantchain                     |
| 274        | OGC     | Onegram                           |
| 275        | SHIT    | Shitcoin                          |
| 276        | ANDES   | Andescoin                         |
| 277        | AREPA   | Arepacoin                         |
| 278        | BOLI    | Bolivarcoin                       |
| 279        | RIL     | Rilcoin                           |
| 280        | HTR     | Hathor Network                    |
| 281        | ACME    | Accumulate                        |
| 282        | BRAVO   | BRAVO                             |
| 283        | ALGO    | Algorand                          |
| 284        | BZX     | Bitcoinzero                       |
| 285        | GXX     | GravityCoin                       |
| 286        | HEAT    | HEAT                              |
| 287        | XDN     | DigitalNote                       |
| 288        | FSN     | FUSION                            |
| 289        | CPC     | Capricoin                         |
| 290        | BOLD    | Bold                              |
| 291        | IOST    | IOST                              |
| 292        | TKEY    | Tkeycoin                          |
| 293        | USE     | Usechain                          |
| 294        | BCZ     | BitcoinCZ                         |
| 295        | IOC     | Iocoin                            |
| 296        | ASF     | Asofe                             |
| 297        | MASS    | MASS                              |
| 298        | FAIR    | FairCoin                          |
| 299        | NUKO    | Nekonium                          |
| 300        | GNX     | Genaro Network                    |
| 301        | DIVI    | Divi Project                      |
| 302        | CMT     | Community                         |
| 303        | EUNO    | EUNO                              |
| 304        | IOTX    | IoTeX                             |
| 305        | ONION   | DeepOnion                         |
| 306        | 8BIT    | 8Bit                              |
| 307        | ATC     | AToken Coin                       |
| 308        | BTS     | Bitshares                         |
| 309        | CKB     | Nervos CKB                        |
| 310        | UGAS    | Ultrain                           |
| 311        | ADS     | Adshares                          |
| 312        | ARA     | Aura                              |
| 313        | ZIL     | Zilliqa                           |
| 314        | MOAC    | MOAC                              |
| 315        | SWTC    | SWTC                              |
| 316        | VNSC    | vnscoin                           |
| 317        | PLUG    | Pl^g                              |
| 318        | MAN     | Matrix AI Network                 |
| 319        | ECC     | ECCoin                            |
| 320        | RPD     | Rapids                            |
| 321        | RAP     | Rapture                           |
| 322        | GARD    | Hashgard                          |
| 323        | ZER     | Zero                              |
| 324        | EBST    | eBoost                            |
| 325        | SHARD   | Shard                             |
| 326        | MRX     | Metrix Coin                       |
| 327        | CMM     | Commercium                        |
| 328        | BLOCK   | Blocknet                          |
| 329        | AUDAX   | AUDAX                             |
| 330        | LUNA    | Terra                             |
| 331        | ZPM     | zPrime                            |
| 332        | KUVA    | Kuva Utility Note                 |
| 333        | MEM     | MemCoin                           |
| 334        | CS      | Credits                           |
| 335        | SWIFT   | SwiftCash                         |
| 336        | FIX     | FIX                               |
| 337        | CPC     | CPChain                           |
| 338        | VGO     | VirtualGoodsToken                 |
| 339        | DVT     | DeVault                           |
| 340        | N8V     | N8VCoin                           |
| 341        | MTNS    | OmotenashiCoin                    |
| 342        | BLAST   | BLAST                             |
| 343        | DCT     | DECENT                            |
| 344        | AUX     | Auxilium                          |
| 345        | USDP    | USDP                              |
| 346        | HTDF    | HTDF                              |
| 347        | YEC     | Ycash                             |
| 348        | QLC     | QLC Chain                         |
| 349        | TEA     | Icetea Blockchain                 |
| 350        | ARW     | ArrowChain                        |
| 351        | MDM     | Medium                            |
| 352        | CYB     | Cybex                             |
| 353        | LTO     | LTO Network                       |
| 354        | DOT     | Polkadot                          |
| 355        | AEON    | Aeon                              |
| 356        | RES     | Resistance                        |
| 357        | AYA     | Aryacoin                          |
| 358        | DAPS    | Dapscoin                          |
| 359        | CSC     | CasinoCoin                        |
| 360        | VSYS    | V Systems                         |
| 361        | NOLLAR  | Nollar                            |
| 362        | XNOS    | NOS                               |
| 363        | CPU     | CPUchain                          |
| 364        | LAMB    | Lambda Storage Chain              |
| 365        | VCT     | ValueCyber                        |
| 366        | CZR     | Canonchain                        |
| 367        | ABBC    | ABBC                              |
| 368        | HET     | HET                               |
| 369        | XAS     | Asch                              |
| 370        | VDL     | Vidulum                           |
| 371        | MED     | MediBloc                          |
| 372        | ZVC     | ZVChain                           |
| 373        | VESTX   | Vestx                             |
| 374        | DBT     | DarkBit                           |
| 375        | SEOS    | SuperEOS                          |
| 376        | MXW     | Maxonrow                          |
| 377        | ZNZ     | ZENZO                             |
| 378        | XCX     | XChain                            |
| 379        | SOX     | SonicX                            |
| 380        | NYZO    | Nyzo                              |
| 381        | ULC     | ULCoin                            |
| 382        | RYO     | Ryo Currency                      |
| 383        | KAL     | Kaleidochain                      |
| 384        | XSN     | Stakenet                          |
| 385        | DOGEC   | DogeCash                          |
| 386        | BMV     | Bitcoin Matteo's Vision           |
| 387        | QBC     | Quebecoin                         |
| 388        | IMG     | ImageCoin                         |
| 389        | QOS     | QOS                               |
| 390        | PKT     | PKT                               |
| 391        | LHD     | LitecoinHD                        |
| 392        | CENNZ   | CENNZnet                          |
| 393        | HSN     | Hyper Speed Network               |
| 394        | CRO     | Crypto Chain                      |
| 395        | UMBRU   | Umbru                             |
| 396        | EVER    | Everscale                         |
| 397        | NEAR    | NEAR Protocol                     |
| 398        | XPC     | XPChain                           |
| 399        | ZOC     | 01coin                            |
| 400        | NIX     | NIX                               |
| 401        | UC      | Utopiacoin                        |
| 402        | GALI    | Galilel                           |
| 403        | OLT     | Oneledger                         |
| 404        | XBI     | XBI                               |
| 405        | DONU    | DONU                              |
| 406        | EARTHS  | Earths                            |
| 407        | HDD     | HDDCash                           |
| 408        | SUGAR   | Sugarchain                        |
| 409        | AILE    | AileCoin                          |
| 410        | TENT    | TENT                              |
| 411        | TAN     | Tangerine Network                 |
| 412        | AIN     | AIN                               |
| 413        | MSR     | Masari                            |
| 414        | SUMO    | Sumokoin                          |
| 415        | ETN     | Electroneum                       |
| 416        | BYTZ    | BYTZ                              |
| 417        | WOW     | Wownero                           |
| 418        | XTNC    | XtendCash                         |
| 419        | LTHN    | Lethean                           |
| 420        | NODE    | NodeHost                          |
| 421        | AGM     | Argoneum                          |
| 422        | CCX     | Conceal Network                   |
| 423        | TNET    | Title Network                     |
| 424        | TELOS   | TelosCoin                         |
| 425        | AION    | Aion                              |
| 426        | BC      | Bitcoin Confidential              |
| 427        | KTV     | KmushiCoin                        |
| 428        | ZCR     | ZCore                             |
| 429        | ERG     | Ergo                              |
| 430        | PESO    | Criptopeso                        |
| 431        | BTC2    | Bitcoin 2                         |
| 432        | XRPHD   | XRPHD                             |
| 433        | WE      | WE Coin                           |
| 434        | KSM     | Kusama                            |
| 435        | PCN     | Peepcoin                          |
| 436        | NCH     | NetCloth                          |
| 437        | ICU     | CHIPO                             |
| 438        | FNSA    | FINSCHIA                          |
| 439        | DTP     | DeVault Token Protocol            |
| 440        | BTCR    | Bitcoin Royale                    |
| 441        | AERGO   | AERGO                             |
| 442        | XTH     | Dothereum                         |
| 443        | LV      | Lava                              |
| 444        | PHR     | Phore                             |
| 445        | VITAE   | Vitae                             |
| 446        | COCOS   | Cocos-BCX                         |
| 447        | DIN     | Dinero                            |
| 448        | SPL     | Simplicity                        |
| 449        | YCE     | MYCE                              |
| 450        | XLR     | Solaris                           |
| 451        | KTS     | Klimatas                          |
| 452        | DGLD    | DGLD                              |
| 453        | XNS     | Insolar                           |
| 454        | EM      | EMPOW                             |
| 455        | SHN     | ShineBlocks                       |
| 456        | SEELE   | Seele                             |
| 457        | AE      | æternity                          |
| 458        | ODX     | ObsidianX                         |
| 459        | KAVA    | Kava                              |
| 460        | GLEEC   | GLEEC                             |
| 461        | FIL     | Filecoin                          |
| 462        | RUTA    | Rutanio                           |
| 463        | CSDT    | CSDT                              |
| 464        | ETI     | EtherInc                          |
| 465        | ZSLP    | Zclassic Simple Ledger Protocol   |
| 466        | ERE     | EtherCore                         |
| 467        | DX      | DxChain Token                     |
| 468        | CPS     | Capricoin+                        |
| 469        | BTH     | Bithereum                         |
| 470        | MESG    | MESG                              |
| 471        | FIMK    | FIMK                              |
| 472        | AR      | Arweave                           |
| 473        | OGO     | Origo                             |
| 474        | ROSE    | Oasis Network                     |
| 475        | BARE    | BARE Network                      |
| 476        | GLEEC   | GleecBTC                          |
| 477        | CLR     | Color Coin                        |
| 478        | RNG     | Ring                              |
| 479        | OLO     | Tool Global                       |
| 480        | PEXA    | Pexa                              |
| 481        | MOON    | Mooncoin                          |
| 482        | OCEAN   | Ocean Protocol                    |
| 483        | BNT     | Bluzelle Native                   |
| 484        | AMO     | AMO Blockchain                    |
| 485        | FCH     | FreeCash                          |
| 486        | LAT     | PlatON                            |
| 487        | COIN    | Bitcoin Bank                      |
| 488        | VEO     | Amoveo                            |
| 489        | CCA     | Counos Coin                       |
| 490        | GFN     | Graphene                          |
| 491        | BIP     | Minter Network                    |
| 492        | KPG     | Kunpeng Network                   |
| 493        | FIN     | FINL Chain                        |
| 494        | BAND    | Band                              |
| 495        | DROP    | Dropil                            |
| 496        | BHT     | Bluehelix Chain                   |
| 497        | LYRA    | Scrypta                           |
| 498        | CS      | Credits                           |
| 499        | RUPX    | Rupaya                            |
| 500        | THETA   | Theta                             |
| 501        | SOL     | Solana                            |
| 502        | THT     | ThoughtAI                         |
| 503        | CFX     | Conflux                           |
| 504        | KUMA    | Kumacoin                          |
| 505        | HASH    | Provenance                        |
| 506        | CSPR    | Casper                            |
| 507        | EARTH   | EARTH                             |
| 508        | EGLD    | MultiversX                        |
| 509        | CHI     | Xaya                              |
| 510        | KOTO    | Koto                              |
| 511        | OTC     | θ                                 |
| 512        | RXD     | Radiant                           |
| 513        | SEELEN  | Seele-N                           |
| 514        | AETH    | AETH                              |
| 515        | DNA     | Idena                             |
| 516        | VEE     | Virtual Economy Era               |
| 517        | SIERRA  | SierraCoin                        |
| 518        | LET     | Linkeye                           |
| 519        | BSC     | Bitcoin Smart Contract            |
| 520        | BTCV    | BitcoinVIP                        |
| 521        | ABA     | Dabacus                           |
| 522        | SCC     | StakeCubeCoin                     |
| 523        | EDG     | Edgeware                          |
| 524        | AMS     | AmsterdamCoin                     |
| 525        | GOSS    | GOSSIP Coin                       |
| 526        | BU      | BUMO                              |
| 527        | GRAM    | GRAM                              |
| 528        | YAP     | Yapstone                          |
| 529        | SCRT    | Secret Network                    |
| 530        | NOVO    | Novo                              |
| 531        | GHOST   | Ghost                             |
| 532        | HST     | HST                               |
| 533        | PRJ     | ProjectCoin                       |
| 534        | YOU     | YOUChain                          |
| 535        | XHV     | Haven Protocol                    |
| 536        | BYND    | Beyondcoin                        |
| 537        | JOYS    | Joys Digital                      |
| 538        | VAL     | Valorbit                          |
| 539        | FLOW    | Flow                              |
| 540        | SMESH   | Spacemesh Coin                    |
| 541        | SCDO    | SCDO                              |
| 542        | IQS     | IQ-Cash                           |
| 543        | BIND    | Compendia                         |
| 544        | COINEVO | Coinevo                           |
| 545        | SCRIBE  | Scribe                            |
| 546        | HYN     | Hyperion                          |
| 547        | BHP     | BHP                               |
| 548        | BBC     | BigBang Core                      |
| 549        | MKF     | MarketFinance                     |
| 550        | XDC     | XDC Network                       |
| 551        | STR     | Straightedge                      |
| 552        | SUM     | Sumcoin                           |
| 553        | HBC     | HuobiChain                        |
| 554        |         | *reserved*                        |
| 555        | BCS     | Bitcoin Smart                     |
| 556        | KTS     | Kratos                            |
| 557        | LKR     | Lkrcoin                           |
| 558        | TAO     | Tao                               |
| 559        | XWC     | Whitecoin                         |
| 560        | DEAL    | DEAL                              |
| 561        | NTY     | Nexty                             |
| 562        | TOP     | TOP NetWork                       |
| 563        |         | *reserved*                        |
| 564        | AG      | Agoric                            |
| 565        | CICO    | Coinicles                         |
| 566        | IRIS    | Irisnet                           |
| 567        | NCG     | Nine Chronicles                   |
| 568        | LRG     | Large Coin                        |
| 569        | SERO    | Super Zero Protocol               |
| 570        | BDX     | Beldex                            |
| 571        | CCXX    | Counos X                          |
| 572        | SLS     | Saluscoin                         |
| 573        | SRM     | Serum                             |
| 574        |         | *reserved*                        |
| 575        | VIVT    | VIDT Datalink                     |
| 576        | BPS     | BitcoinPoS                        |
| 577        | NKN     | NKN                               |
| 578        | ICL     | ILCOIN                            |
| 579        | BONO    | Bonorum                           |
| 580        | PLC     | PLATINCOIN                        |
| 581        | DUN     | Dune                              |
| 582        | DMCH    | Darmacash                         |
| 583        | CTC     | Creditcoin                        |
| 584        | KELP    | Haidai Network                    |
| 585        | GBCR    | GoldBCR                           |
| 586        | XDAG    | XDAG                              |
| 587        | PRV     | Incognito Privacy                 |
| 588        | SCAP    | SafeCapital                       |
| 589        | TFUEL   | Theta Fuel                        |
| 590        | GTM     | Gentarium                         |
| 591        | RNL     | RentalChain                       |
| 592        | GRIN    | Grin                              |
| 593        | MWC     | MimbleWimbleCoin                  |
| 594        | DOCK    | Dock                              |
| 595        | POLYX   | Polymesh                          |
| 596        | DIVER   | Divergenti                        |
| 597        | XEP     | Electra Protocol                  |
| 598        | APN     | Apron                             |
| 599        | TFC     | Turbo File Coin                   |
| 600        | UTE     | Unit-e                            |
| 601        | MTC     | Metacoin                          |
| 602        | NC      | NobodyCash                        |
| 603        | XINY    | Xinyuehu                          |
| 604        | DYN     | Dynamo                            |
| 605        | BUFS    | Buffer                            |
| 606        | STOS    | Stratos                           |
| 607        | TON     | TON                               |
| 608        | TAFT    | TAFT                              |
| 609        | HYDRA   | HYDRA                             |
| 610        | NOR     | Noir                              |
| 611        |         | Manta Network Private Asset       |
| 612        |         | Calamari Network Private Asset    |
| 613        | WCN     | Widecoin                          |
| 614        | OPT     | Optimistic Ethereum               |
| 615        | PSWAP   | PolkaSwap                         |
| 616        | VAL     | Validator                         |
| 617        | XOR     | Sora                              |
| 618        | SSP     | SmartShare                        |
| 619        | DEI     | DeimosX                           |
| 620        |         | *reserved*                        |
| 621        | ZERO    | Singularity                       |
| 622        | ALPHA   | AlphaDAO                          |
| 623        | BDECO   | BDCashProtocol Ecosystem          |
| 624        | NOBL    | Nobility                          |
| 625        | EAST    | Eastcoin                          |
| 626        | KDA     | Kadena                            |
| 627        | SOUL    | Phantasma                         |
| 628        | LORE    | Gitopia                           |
| 629        | FNR     | Fincor                            |
| 630        | NEXUS   | Nexus                             |
| 631        | QTZ     | Quartz                            |
| 632        | MAS     | Massa                             |
| 633        | CALL    | Callchain                         |
| 634        | VAL     | Validity                          |
| 635        | POKT    | Pocket Network                    |
| 636        | EMIT    | EMIT                              |
| 637        | APTOS   | Aptos                             |
| 638        | ADON    | ADON                              |
| 639        | BTSG    | BitSong                           |
| 640        | LFC     | Leofcoin                          |
| 641        | KCS     | KuCoin Shares                     |
| 642        | KCC     | KuCoin Community Chain            |
| 643        | AZERO   | Aleph Zero                        |
| 644        | TREE    | Tree                              |
| 645        | LX      | Lynx                              |
| 646        | XLN     | Lunarium                          |
| 647        | CIC     | CIC Chain                         |
| 648        | ZRB     | Zarb                              |
| 649        |         | *reserved*                        |
| 650        | UCO     | Archethic                         |
| 651        | SFX     | Safex Cash                        |
| 652        | SFT     | Safex Token                       |
| 653        | WSFX    | Wrapped Safex Cash                |
| 654        | USDG    | US Digital Gold                   |
| 655        | WMP     | WAMP                              |
| 656        | EKTA    | Ekta                              |
| 657        | YDA     | YadaCoin                          |
| 658        | WHIVE   | Whive                             |
| 659        | KOIN    | Koinos                            |
| 660        | PIRATE  | PirateCash                        |
| 661        | UNQ     | Unique                            |
| 662        | ULM     | UltonSmartchain                   |
| 663        | SFRX    | EtherGem Sapphire                 |
| 664        | BSTY    | GlobalBoost-Y                     |
| 665        | IMP     | Impact Protocol                   |
| 666        | ACT     | Achain                            |
| 667        | PRKL    | Perkle                            |
| 668        | SSC     | SelfSell                          |
| 669        | GC      | GateChain                         |
| 670        | PLGR    | Pledger                           |
| 671        | MPLGR   | Pledger                           |
| 672        | KNOX    | Knox                              |
| 673        | ZED     | ZED                               |
| 674        | CNDL    | Candle                            |
| 675        | WLKR    | Walker Crypto Innovation Index    |
| 676        | WLKRR   | Walker                            |
| 677        | YUNGE   | Yunge                             |
| 678        | Voken   | Voken                             |
| 679        | APL     | Apollo                            |
| 680        | Evrynet | Evrynet                           |
| 681        | NENG    | Nengcoin                          |
| 682        | CHTA    | Cheetahcoin                       |
| 683        | ALEO    | Aleo Network                      |
| 684        | HMS     | Hemis                             |
| 685        | OAS     | Oasys                             |
| 686        | KAR     | Karura Network                    |
| 687        | FLON    | FullOn Network                    |
| 688        | CET     | CoinEx Chain                      |
| 689        | XLINK   | XLink Chain                       |
| 690        | KLV     | KleverChain                       |
| 691        | TNT     | Tangle                            |
| 692        | GTG     | Gotigin                           |
| 693        | NET     | RealityNet                        |
| 694        | VTBC    | VTB Community                     |
| 695        | DIONE   | Odyssey Chain                     |
| 696        | LUM     | Lumos                             |
| 697        | AVA     | Avalon                            |
| 698        | VEIL    | Veil                              |
| 699        | GTB     | GotaBit                           |
| 700        | XDAI    | xDai                              |
| 701        | COM     | Commercio                         |
| 702        | CCC     | Commercio Cash Credit             |
| 703        | SNR     | Sonr                              |
| 704        | RAQ     | Ra Quantum                        |
| 705        | PEG     | Pegasus Token                     |
| 706        | LKG     | Lionking                          |
| 707        | MCOIN   | Moneta Coin                       |
| 708        |         | *reserved*                        |
| 709        | AVAIL   | Avail                             |
| 710        | FURY    | Highbury                          |
| 711        | CHC     | Chaincoin                         |
| 712        | SERF    | Serfnet                           |
| 713        | XTL     | Katal Chain                       |
| 714        | BNB     | Binance                           |
| 715        | SIN     | Sinovate                          |
| 716        | DLN     | Delion                            |
| 717        | BONTE   | Bontecoin                         |
| 718        | PEER    | Peer                              |
| 719        | ZET     | Zetacoin                          |
| 720        | ABY     | Artbyte                           |
| 721        | PGX     | Mirai Chain                       |
| 722        | IL8P    | InfiniLooP                        |
| 723        | VOI     | Voi                               |
| 724        | XVC     | Vanillacash                       |
| 725        | MCX     | MultiCash                         |
| 726        | TARA    | Taraxa                            |
| 727        | BLU     | BluCrates                         |
| 728        | BFC     | BFC                               |
| 729        | DCC     | DecentraCast                      |
| 730        | HEALIOS | Tenacity                          |
| 731        | BMK     | Bitmark                           |
| 732        | FUGA    | Fuga token                        |
| 733        | TBC     | TBChat                            |
| 734        | DENTX   | DENTNet                           |
| 735        | NBY     | Neobytes                          |
| 736        | BABY    | BABY                              |
| 737        | ATOP    | Financial Blockchain              |
| 738        | BTE     | Bitweb                            |
| 739        | DPC     | Dpowcoin (DualPowCoin)            |
| 740        | MDC     | MyDataCoin                        |
| 741        | RIV     | Rigvid                            |
| 742        | LTO     | LTO Network                       |
| 743        | LKY     | LuckyCoin                         |
| 744        | DUSK    | Dusk                              |
| 745        | DIMI    | DiminutiveCoin                    |
| 746        | PLM     | Palladium                         |
| 747        | CFG     | Centrifuge                        |
| 748        |         |                                   |
| 749        |         |                                   |
| 750        | XPRT    | Persistence                       |
| 751        |         |                                   |
| 752        |         |                                   |
| 753        |         | Age X25519 Encryption             |
| 754        |         | Age NIST Encryption               |
| 755        |         |                                   |
| 756        |         |                                   |
| 757        | HONEY   | HoneyWood                         |
| 758        | XDD     | XDDCoin                           |
| 759        | TBI     | TBicloud                          |
| 760        |         |                                   |
| 761        |         |                                   |
| 762        | BELLS   | Bellscoin                         |
| 763        |         |                                   |
| 764        |         |                                   |
| 765        | TGN     | Tagion                            |
| 766        | QBT     | QuantaBit                         |
| 767        | LLD     | Liberland                         |
| 768        | BALLZ   | Ballzcoin                         |
| 769        |         |                                   |
| 770        | COSA    | Cosanta                           |
| 771        | BR      | BR                                |
| 772        |         |                                   |
| 773        | CSB     | CosmoBliss                        |
| 774        |         |                                   |
| 775        | PLSR    | Pulsar Coin                       |
| 776        | KEY     | Keymaker Coin                     |
| 777        | BTW     | Bitcoin World                     |
| 778        |         |                                   |
| 779        | UCHAIN  | UCHAIN                            |
| 780        | PLCUC   | PLC Ultima Classic                |
| 781        | PLCUX   | PLC Ultima X                      |
| 782        | PLCU    | PLC Ultima                        |
| 783        | SMARTBC | SMART Blockchain                  |
| 784        | SUI     | Sui                               |
| 785        | ULTIMA  | ULTIMA                            |
| 786        | UIDD    | UIDD                              |
| 787        | ACA     | Acala                             |
| 788        | BNC     | Bifrost                           |
| 789        | TAU     | Lamden                            |
| 790        | LKY     | Luckycoin                         |
| 791        | SOMA    | Soma                              |
| 792        |         |                                   |
| 793        |         |                                   |
| 794        | INTR    | Interlay                          |
| 795        | KINT    | Kintsugi                          |
| 796        |         |                                   |
| 797        | MVRX    | Muvor ERP                         |
| 798        |         |                                   |
| 799        | PDEX    | Polkadex                          |
| 800        | BEET    | Beetle Coin                       |
| 801        | DST     | DSTRA                             |
| 802        | CY      | Cyberyen                          |
| 803        | RYME    | Ryme Network                      |
| 804        | ZKS     | zkSync                            |
| 805        | SCASH   | Scash                             |
| 806        |         |                                   |
| 807        |         |                                   |
| 808        | QVT     | Qvolta                            |
| 809        | SDN     | Shiden Network                    |
| 810        | ASTR    | Astar Network                     |
| 811        |         | *reserved*                        |
| 812        |         |                                   |
| 813        | MEER    | Qitmeer                           |
| 814        |         |                                   |
| 815        | FACT    | ImFACT                            |
| 816        | FSC     | FSC                               |
| 817        |         |                                   |
| 818        | VET     | VeChain Token                     |
| 819        | REEF    | Reef                              |
| 820        | CLO     | Callisto                          |
| 821        |         |                                   |
| 822        | BDB     | BigchainDB                        |
| 823        | TBL     | TBLINK                            |
| 824        | RBNT    | Redbelly Network                  |
| 825        |         |                                   |
| 826        | YBC     | YBChain                           |
| 827        | ACE     | Endurance                         |
| 828        | CCN     | ComputeCoin                       |
| 829        | BBA     | BBACHAIN                          |
| 830        |         |                                   |
| 831        | CRUZ    | cruzbit                           |
| 832        | SAPP    | Sapphire                          |
| 833        | 777     | Jackpot                           |
| 834        | KYAN    | Kyanite                           |
| 835        | AZR     | Azzure                            |
| 836        | CFL     | CryptoFlow                        |
| 837        | DASHD   | Dash Diamond                      |
| 838        | TRTT    | Trittium                          |
| 839        | UCR     | Ultra Clear                       |
| 840        | PNY     | Peony                             |
| 841        | BECN    | Beacon                            |
| 842        | MONK    | Monk                              |
| 843        | SAGA    | CryptoSaga                        |
| 844        | SUV     | Suvereno                          |
| 845        | ESK     | EskaCoin                          |
| 846        | OWO     | OneWorld Coin                     |
| 847        | PEPS    | PEPS Coin                         |
| 848        | BIR     | Birake                            |
| 849        | MOBIC   | MobilityCoin                      |
| 850        | FLS     | Flits                             |
| 851        | FRECO   | Freco                             |
| 852        | DSM     | Desmos                            |
| 853        | PRCY    | PRCY Coin                         |
| 854        |         |                                   |
| 855        |         |                                   |
| 856        | TB      | TBCoin                            |
| 857        |         |                                   |
| 858        | HVH     | HAVAH                             |
| 859        |         |                                   |
| 860        | XBIT    | XBIT Coin                         |
| 861        |         |                                   |
| 862        |         |                                   |
| 863        |         |                                   |
| 864        | CVM     | Convex                            |
| 865        |         |                                   |
| 866        | MOB     | MobileCoin                        |
| 867        |         |                                   |
| 868        | IF      | Infinitefuture                    |
| 869        | TXFLOW  | TxFlow                            |
| 870        |         |                                   |
| 871        |         |                                   |
| 872        |         |                                   |
| 873        | QUORUM  | Quorum                            |
| 874        |         |                                   |
| 875        |         |                                   |
| 876        |         |                                   |
| 877        | NAM     | Namada                            |
| 878        | SCR     | Scorum Network                    |
| 879        |         |                                   |
| 880        | LUM     | Lum Network                       |
| 881        | AEGS    | Aegisum                           |
| 882        |         |                                   |
| 883        | ZBC     | ZooBC                             |
| 884        |         |                                   |
| 885        | XCN     | XCoin                             |
| 886        | ADF     | AD Token                          |
| 887        |         |                                   |
| 888        | NEO     | NEO                               |
| 889        | TOMO    | TOMO                              |
| 890        | XSEL    | Seln                              |
| 891        |         |                                   |
| 892        |         |                                   |
| 893        |         |                                   |
| 894        |         |                                   |
| 895        |         |                                   |
| 896        | LKSC    | LKSCoin                           |
| 897        |         |                                   |
| 898        | AS      | Assetchain                        |
| 899        | XEC     | eCash                             |
| 900        | LMO     | Lumeneo                           |
| 901        | NXT     | NxtMeta                           |
| 902        |         |                                   |
| 903        | EGN     | EGAHN Intelligence Network        |
| 904        | HNT     | Helium                            |
| 905        |         |                                   |
| 906        | XPX     | Sirius                            |
| 907        | FIS     | StaFi                             |
| 908        |         |                                   |
| 909        | SGE     | Saage                             |
| 910        |         |                                   |
| 911        | GERT    | Gert                              |
| 912        |         |                                   |
| 913        | VARA    | Vara Network                      |
| 914        |         |                                   |
| 915        |         |                                   |
| 916        | META    | Metadium                          |
| 917        | FRA     | Findora                           |
| 918        |         |                                   |
| 919        | CCD     | Concordium                        |
| 920        |         |                                   |
| 921        | AVN     | Avian Network                     |
| 922        |         |                                   |
| 923        |         |                                   |
| 924        |         |                                   |
| 925        | DIP     | Dipper Network                    |
| 926        |         |                                   |
| 927        |         |                                   |
| 928        | GHM     | HermitMatrixNetwork               |
| 929        |         |                                   |
| 930        |         |                                   |
| 931        | RUNE    | THORChain (RUNE)                  |
| 932        |         |                                   |
| 933        |         |                                   |
| 934        |         |                                   |
| 935        |         |                                   |
| 936        |         |                                   |
| 937        |         |                                   |
| 938        | MGO     | Mango Network                     |
| 939        | AB      | Argot Protocol                    |
| 940        |         |                                   |
| 941        |         | *reserved*                        |
| 942        | KCN     | Kylacoin                          |
| 943        | LCN     | Lyncoin                           |
| 944        |         |                                   |
| 945        | UNLOCK  | Jasiri protocol                   |
| 946        |         |                                   |
| 947        |         |                                   |
| 948        |         |                                   |
| 949        |         |                                   |
| 950        | CNDT    | Conduct Protocol                  |
| 951        |         |                                   |
| 952        |         |                                   |
| 953        |         |                                   |
| 954        |         |                                   |
| 955        | LTP     | LifetionCoin                      |
| 956        |         |                                   |
| 957        |         |                                   |
| 958        |         | KickSoccer                        |
| 959        |         |                                   |
| 960        | VKAX    | Vkax                              |
| 961        |         |                                   |
| 962        |         |                                   |
| 963        | SYL     | OpenSY                            |
| 964        |         |                                   |
| 965        | ATLA    | Atleta Network                    |
| 966        | MATIC   | Matic                             |
| 967        |         |                                   |
| 968        | UNW     | UNW                               |
| 969        | QI      | Quai Network                      |
| 970        | TWINS   | TWINS                             |
| 971        |         |                                   |
| 972        |         |                                   |
| 973        |         |                                   |
| 974        |         |                                   |
| 975        |         | TrustNet                          |
| 976        |         |                                   |
| 977        | TLOS    | Telos                             |
| 978        |         |                                   |
| 979        |         |                                   |
| 980        |         |                                   |
| 981        | TAFECO  | Taf ECO Chain                     |
| 982        |         |                                   |
| 983        |         |                                   |
| 984        |         |                                   |
| 985        | AU      | Autonomy                          |
| 986        |         |                                   |
| 987        | VCG     | VipCoin                           |
| 988        | XAZAB   | Xazab core                        |
| 989        | AIOZ    | AIOZ                              |
| 990        | CORE    | TX                                |
| 991        | PEC     | Phoenix                           |
| 992        | UNT     | Unit                              |
| 993        | XRB     | X Currency                        |
| 994        | QUAI    | Quai Network                      |
| 995        | CAPS    | Ternoa                            |
| 996        | OKT     | OKChain Token                     |
| 997        | SUM     | Solidum                           |
| 998        | LBTC    | Lightning Bitcoin                 |
| 999        | BCD     | Bitcoin Diamond                   |
| 1000       | BTN     | Bitcoin New                       |
| 1001       | TT      | ThunderCore                       |
| 1002       | BKT     | BanKitt                           |
| 1003       | NODL    | Nodle                             |
| 1004       | PCOIN   | PCOIN                             |
| 1005       | TAO     | Bittensor                         |
| 1006       | HSK     | HashKey Chain                     |
| 1007       | FTM     | Fantom                            |
| 1008       | RPG     | RPG                               |
| 1009       | LAKE    | iconLake                          |
| 1010       | HT      | Huobi ECO Chain                   |
| 1011       | ELV     | Eluvio                            |
| 1012       | JOC     | Japan Open Chain                  |
| 1013       | BIC     | Beincrypto                        |
| 1014       | JOY     | Joystream                         |
| 1015       | ZCX     | ZEN Exchange Token                |
| 1016       |         | *reserved*                        |
| 1017       | ZTC     | Zenchain                          |
| 1018       | ZANO    | Zano                              |
| 1019       | GEEQ    | Geeq                              |
| 1019       | ZENO    | Zenotta                           |
| 1020       | EVC     | Evrice                            |
| 1021       | PKOIN   | Pocketcoin                        |
| 1022       | XRD     | Radix DLT                         |
| 1023       | ONE     | HARMONY-ONE (Legacy)              |
| 1024       | ONT     | Ontology                          |
| 1025       | CZZ     | Classzz                           |
| 1026       | KEX     | Kira Exchange Token               |
| 1027       | MCM     | Mochimo                           |
| 1028       | PLS     | Pulse Coin                        |
| 1029       | ZIG     | Zig Zag                           |
| 1030       | XYNC    | Xync Network                      |
| 1031       | NPT     | Neptune                           |
| 1032       | BTCR    | BTCR                              |
| 1033       | OAG     | Orange                            |
| 1034       | ROOT    | IceRoot                           |
| 1035       | AOK     | AokChain                          |
| 1036       | NEMB    | Nember                            |
| 1042       | MFID    | Moonfish ID                       |
| 1100       | CROSS   | Cross Chain                       |
| 1105       | KDG     | KnowDoGraph                       |
| 1110       | ZRA     | ZERA                              |
| 1111       | BBC     | Big Bitcoin                       |
| 1116       | CORE    | Core                              |
| 1120       | RISE    | RISE                              |
| 1122       | CMT     | CyberMiles Token                  |
| 1128       | ETSC    | Ethereum Social                   |
| 1129       | DFI     | DeFiChain                         |
| 1130       | DFI     | DeFiChain EVM Network             |
| 1134       | MESH    | StateMesh                         |
| 1137       | $DAG    | Constellation Labs                |
| 1145       | CDY     | Bitcoin Candy                     |
| 1155       | ENJ     | Enjin Coin                        |
| 1170       | HOO     | Hoo Smart Chain                   |
| 1200       | GNK     | Gonka                             |
| 1234       | ALPH    | Alephium                          |
| 1236       |         | Masca                             |
| 1237       |         | Nostr                             |
| 1238       |         | SSH                               |
| 1239       |         | OpenPGP                           |
| 1240       |         | X.509                             |
| 1241       |         | WireGuard                         |
| 1280       |         | Kudos Setler                      |
| 1284       | GLMR    | Moonbeam                          |
| 1285       | MOVR    | Moonriver                         |
| 1286       | DSG     | Dessage Social Protocol           |
| 1298       | WPC     | Wpc                               |
| 1308       | WEI     | WEI                               |
| 1312       | BITS    | Entropy                           |
| 1313       | GAEL    | Gaelium                           |
| 1331       | NACKL   | Acki Nacki                        |
| 1337       | DFC     | Defcoin                           |
| 1338       | IRON    | Iron Fish                         |
| 1339       | WNSD    | Winsdet                           |
| 1348       | ISLM    | IslamicCoin                       |
| 1370       | ELEK    | Elektron                          |
| 1397       | HYC     | Hycon                             |
| 1410       | TENTSLP | TENT Simple Ledger Protocol       |
| 1420       | DEV     | DogecoinEV                        |
| 1447       | DNR     | Dinero                            |
| 1448       | DIN     | Dinero v7                         |
| 1510       | XSC     | XT Smart Chain                    |
| 1512       | AAC     | Double-A Chain                    |
| 1524       |         | Taler                             |
| 1533       | BEAM    | Beam                              |
| 1536       | GAS     | BubiChain                         |
| 1540       | ATHENA  | Athena                            |
| 1551       | SDK     | Sovereign SDK                     |
| 1555       | APC     | Apc Chain                         |
| 1616       | ELF     | AELF                              |
| 1618       | AUDL    | AUDL                              |
| 1620       | ATH     | Atheios                           |
| 1627       | LUME    | Lume Web                          |
| 1642       | NEW     | Newton                            |
| 1657       | BTA     | Btachain                          |
| 1668       | NEOX    | Neoxa                             |
| 1669       | MEWC    | Meowcoin                          |
| 1688       | BCX     | BitcoinX                          |
| 1707       | TRMP    | TrumPOW                           |
| 1729       | XTZ     | Tezos                             |
| 1776       | LBTC    | Liquid BTC                        |
| 1777       | BBP     | Biblepay                          |
| 1784       | JPYS    | JPY Stablecoin                    |
| 1788       | USVAC   | USVACoin                          |
| 1789       | VEGA    | Vega Protocol                     |
| 1815       | ADA     | Cardano                           |
| 1818       | CUBE    | Cube Chain Native Token           |
| 1842       | LIF     | Lifcoin                           |
| 1867       | NORTH   | TrueNorth                         |
| 1888       | ZTX     | Zetrix                            |
| 1899       | XEC     | eCash token                       |
| 1900       | XNA     | Neurai                            |
| 1901       | CLC     | Classica                          |
| 1907       | BITCI   | Bitcicoin                         |
| 1918       | BKC     | Briskcoin                         |
| 1919       | VIPS    | VIPSTARCOIN                       |
| 1926       | CITY    | City Coin                         |
| 1935       | HRC     | Hypercoin                         |
| 1948       | DSV     | Doriancoin                        |
| 1951       | ESA     | Esa                               |
| 1952       | ESC     | EsaCoin                           |
| 1955       | XX      | xx coin                           |
| 1969       | MVRK    | Mavryk Network                    |
| 1977       | XMX     | Xuma                              |
| 1984       | TRTL    | TurtleCoin                        |
| 1985       | SLRT    | Solarti Chain                     |
| 1986       | QTH     | Qing Tong Horizon                 |
| 1987       | EGEM    | EtherGem                          |
| 1988       | MIRA    | Mira Chain                        |
| 1989       | HODL    | HOdlcoin                          |
| 1990       | PHL     | Placeholders                      |
| 1991       | SC      | Sia                               |
| 1995       | MYDOGE  | Mydogecoin                        |
| 1996       | MYT     | Mineyourtime                      |
| 1997       | POLIS   | Polis                             |
| 1998       | XMCC    | Monoeci                           |
| 1999       | COLX    | ColossusXT                        |
| 2000       | GIN     | GinCoin                           |
| 2001       | MNP     | MNPCoin                           |
| 2002       | MLN     | Miraland                          |
| 2003       | ISNA    | iSarrana                          |
| 2009       | QBTC    | qBitcoin                          |
| 2010       | XBT     | Bitcoin Classic                   |
| 2013       | JKC     | Junkcoin                          |
| 2015       | TEER    | Integritee                        |
| 2017       | KIN     | Kin                               |
| 2018       | EOSC    | EOSClassic                        |
| 2019       | GBT     | GoldBean Token                    |
| 2020       | PKC     | PKC                               |
| 2021       | SKT     | Sukhavati                         |
| 2022       | XHT     | Xinghuo Token                     |
| 2023       | COC     | Chat On Chain                     |
| 2024       | USBC    | Universal Ledger USBC             |
| 2025       | ROCK    | Zenrock Labs                      |
| 2026       | ASTRON  | ASTRON Token                      |
| 2027       | UNC     | UniCash                           |
| 2028       | PISO    | PISO Chain                        |
| 2046       | ANY     | Any                               |
| 2048       | MCASH   | MCashChain                        |
| 2049       | TRUE    | TrueChain                         |
| 2050       | MOVO    | Movo Smart Chain                  |
| 2086       | KILT    | KILT Spiritnet                    |
| 2091       | FRQCY   | Frequency                         |
| 2102       | LC2     | LitecoinII                        |
| 2109       | SAMA    | Exosama Network                   |
| 2112       | IoTE    | IoTE                              |
| 2121       | CBTC    | Coordinate BTC (Anduro)           |
| 2122       | QBTC    | Quasar BTC (Anduro)               |
| 2125       | BAY     | BitBay                            |
| 2137       | XRG     | Ergon                             |
| 2199       | SAMA    | Moonsama Network                  |
| 2221       | ASK     | ASK                               |
| 2222       | CWEB    | Coinweb                           |
| 2223       | TRI     | Triangles                         |
| 2285       |         | Qiyi Chain                        |
| 2301       | QTUM    | QTUM                              |
| 2302       | ETP     | Metaverse                         |
| 2303       | GXC     | GXChain                           |
| 2304       | CRP     | CranePay                          |
| 2305       | ELA     | Elastos                           |
| 2338       | SNOW    | Snowblossom                       |
| 2365       | XIN     | Mixin                             |
| 2457       | HYPE    | Hyperliquid                       |
| 2500       | NEXI    | Nexi                              |
| 2570       | AOA     | Aurora                            |
| 2626       | AOXC    | AOXCHAIN                          |
| 2686       | AIPG    | AIPowerGrid                       |
| 2702       | BVT     | BitVault                          |
| 2718       | NAS     | Nebulas                           |
| 2809       | LAN     | Lanify                            |
| 2894       | REOSC   | REOSC Ecosystem                   |
| 2941       | BND     | Blocknode                         |
| 2992       | MAYA    | Maya2C                            |
| 3000       | SM      | Stealth Message                   |
| 3001       | KAT     | Killah Audio Tools                |
| 3003       | LUX     | LUX                               |
| 3030       | HBAR    | Hedera HBAR                       |
| 3054       | HIVE    | Hive Blockchain                   |
| 3073       | MOVE    | Movement                          |
| 3077       | COS     | Contentos                         |
| 3131       | DIP     | Dipnet Blockchain                 |
| 3141       | B1T     | Bit                               |
| 3157       | IVX     | Interverse                        |
| 3172       | PROS    | Pharos                            |
| 3276       | CCC     | CodeChain                         |
| 3282       | IRYS    | Irys                              |
| 3327       | FDCX    | FearDC                            |
| 3333       | SXP     | Solar                             |
| 3338       | PEAQ    | peaq                              |
| 3344       | PLMC    | Polimec                           |
| 3377       | ROI     | ROIcoin                           |
| 3381       | DYN     | Dynamic                           |
| 3383       | SEQ     | Sequence                          |
| 3434       | PEPE    | Pepecoin Core                     |
| 3499       | BLAZE   | Blaze                             |
| 3501       | JFIN    | JFIN Coin                         |
| 3552       | DEO     | Destocoin                         |
| 3564       | DST     | DeStream                          |
| 3601       | CY      | Cybits                            |
| 3630       | EPPIE   | Eppie                             |
| 3757       | MPC     | Partisia Blockchain               |
| 3840       | RED     | ReDeFi RED                        |
| 4040       | FC8     | FCH Network                       |
| 4096       | YEE     | YeeCo                             |
| 4134       | DMD     | DebitMyData                       |
| 4218       | IOTA    | IOTA                              |
| 4219       | SMR     | Shimmer                           |
| 4242       | AXE     | Axe                               |
| 4298       | LOCA    | Loca                              |
| 4343       | XYM     | Symbol                            |
| 4400       | FLUM    | Fluentum                          |
| 4444       | C4E     | Chain4Energy                      |
| 4474       | SHIC    | ShibaCoin                         |
| 4646       | MST     | MST                               |
| 4919       | XVM     | Venidium                          |
| 4976       | VARA    | Vara                              |
| 4999       | BXN     | BlackFort Exchange Network        |
| 5000       | V12     | Vet The Vote                      |
| 5006       | SBC     | Senior Blockchain                 |
| 5031       | SOMI    | Somnia                            |
| 5042       | USDC    | Arc                               |
| 5050       | TAR     | TARCOIN                           |
| 5248       | FIC     | FIC                               |
| 5353       | HNS     | Handshake                         |
| 5404       | ISK     | ISKRA                             |
| 5467       | ALTME   | ALTME                             |
| 5555       | FUND    | Unification                       |
| 5755       | 5TRAT   | 5tratum Coin                      |
| 5757       | STX     | Stacks                            |
| 5895       | VOW     | VowChain VOW                      |
| 5920       | SLU     | SILUBIUM                          |
| 5995       | DUSK    | Dusk Network                      |
| 6060       | GO      | GoChain GO                        |
| 6144       | DTS     | Datos                             |
| 6174       | MOI     | My Own Internet                   |
| 6278       | STEAMX  | Rails Network Mainnet             |
| 6310       | VRL     | Virel Protocol                    |
| 6383       | NEUE    | Dap                               |
| 6532       | UM      | Penumbra                          |
| 6599       | RSC     | Royal Sports City                 |
| 6666       | BPA     | Bitcoin Pizza                     |
| 6688       | SAFE    | SAFE                              |
| 6767       | CC      | Canton Coin                       |
| 6779       | COTI    | COTI                              |
| 6789       | KPEPE   | KingPepe                          |
| 6969       | ROGER   | TheHolyrogerCoin                  |
| 7000       | ZETA    | ZetaChain                         |
| 7007       | SVRN7   | Web 7.0 Sovrona                   |
| 7027       | ELLA    | Ella the heart                    |
| 7028       | AA      | Arthera                           |
| 7070       | DOI     | Doichain                          |
| 7091       | TOPL    | Topl                              |
| 7272       | ABTC    | Alys BTC (Anduro)                 |
| 7331       | KLY     | KLYNTAR                           |
| 7341       | SHFT    | Shyft                             |
| 7518       | MEV     | MEVerse                           |
| 7576       | ADIL    | ADIL Chain                        |
| 7770       | PTG     | Portgiga                          |
| 7777       | BTV     | Bitvote                           |
| 7779       | CPV     | Compverse                         |
| 8000       | SKY     | Skycoin                           |
| 8008       | BERA    | Berachain                         |
| 8017       | ISC     | iSunCoin                          |
| 8080       |         | DSRV                              |
| 8128       | ECR     | eCurrency                         |
| 8168       | VVC     | Vivuscoin                         |
| 8181       | BOC     | BeOne Chain                       |
| 8192       | PAC     | pacprotocol                       |
| 8217       | KAIA    | KAIA                              |
| 8282       | HANEUL  | Haneul                            |
| 8327       | RXB     | Record X-core Blockchain          |
| 8328       | MONEU   | MONEU                             |
| 8339       | BTQ     | BitcoinQuark                      |
| 8444       | XCH     | Chia                              |
| 8453       |         | Base                              |
| 8478       | THRU    | Thru                              |
| 8520       |         | *reserved*                        |
| 8680       | PLMNT   | Planetmint                        |
| 8732       | BLN     | Bullions                          |
| 8733       | ZMR     | Zecnero                           |
| 8738       | ALPH    | Alph Network                      |
| 8800       | AIIR    | BitAiir                           |
| 8866       | GGX     | Golden Gate                       |
| 8886       | GGXT    | Golden Gate Sydney                |
| 8887       | KTA     | Keeta                             |
| 8888       | SBTC    | Super Bitcoin                     |
| 8964       | NULS    | NULS                              |
| 8997       | BBC     | Babacoin                          |
| 8998       | JGC     | JagoanCoin                        |
| 8999       | BTP     | Bitcoin Pay                       |
| 9000       | AVAX    | Avalanche                         |
| 9001       | ARB1    | Arbitrum                          |
| 9002       | BOBA    | Boba                              |
| 9003       | LOOP    | Loopring                          |
| 9004       | STRK    | StarkNet                          |
| 9005       | AVAXC   | Avalanche C-Chain                 |
| 9006       | BSC     | Binance Smart Chain               |
| 9007       | SATOX   | Satoxcoin                         |
| 9008       | STRATO  | STRATO                            |
| 9138       | HRTH    | Hearth                            |
| 9333       | B3C     | B3Chain                           |
| 9339       | BRVA    | Brisvia                           |
| 9345       | WEIL    | Weilliptic                        |
| 9508       | VARTA   | Monetarium                        |
| 9555       | RIN     | Rincoin                           |
| 9797       | NRG     | Energi                            |
| 9888       | BTF     | Bitcoin Faith                     |
| 9969       | OSMI    | Osmium                            |
| 9981       | YTN     | Yenten                            |
| 9999       | GOD     | Bitcoin God                       |
| 10000      | FO      | FIBOS                             |
| 10001      | SPACE   | Space                             |
| 10002      | UNFT    | UNFTChain                         |
| 10007      | S       | SONIC                             |
| 10111      | DHP     | dHealth                           |
| 10226      | RTM     | Raptoreum                         |
| 10242      | AA      | Arthera                           |
| 10291      | XRC     | XRhodium                          |
| 10507      | NUM     | Numbers Protocol                  |
| 10605      | XPI     | Lotus                             |
| 11111      | ESS     | Essentia One                      |
| 11742      | VARCH   | InvArch                           |
| 11743      | TNKR    | Tinkernet                         |
| 11995      | AURE    | Aureus                            |
| 12345      | IPOS    | IPOS                              |
| 12586      | MINA    | Mina                              |
| 12850      | ANLOG   | Analog Timechain                  |
| 13013      | BOB     | Dobbscoin                         |
| 13107      | BTY     | BitYuan                           |
| 13108      | YCC     | Yuan Chain Coin                   |
| 13381      | PHX     | Phoenix                           |
| 14001      | WAX     | Worldwide Asset Exchange          |
| 14159      | FBC     | Fistbump                          |
| 15845      | SDGO    | SanDeGo                           |
| 16181      | XTX     | Totem Live Network                |
| 16661      | 0G      | 0G                                |
| 16754      | ARDR    | Ardor                             |
| 18000      | MTR     | Meter                             |
| 18888      | BTGS    | BitcoinGold                       |
| 19165      | SAFE    | Safecoin                          |
| 19167      | FLUX    | Flux                              |
| 19169      | RITO    | Ritocoin                          |
| 19788      | ML      | Mintlayer                         |
| 19999      | CS      | Cloud Service                     |
| 20036      | XND     | ndau                              |
| 20760      | WJK     | WojakCoin                         |
| 21004      | C4EI    | c4ei                              |
| 21337      | XAH     | Xahau                             |
| 21888      | PAC     | Pactus                            |
| 22504      | PWR     | PWRcoin                           |
| 22597      | XE      | XE                                |
| 23000      | EPIC    | Epic Cash                         |
| 25252      | BELL    | Bellcoin                          |
| 25718      | CHX     | Own                               |
| 26417      | G1      | Ğ1                                |
| 28465      | BTCC    | Bitcoin-Classic                   |
| 29223      | NEXA    | Nexa                              |
| 29888      | QVE     | QVE                               |
| 30001      |         | *reserved*                        |
| 31102      | ESN     | EtherSocial Network               |
| 31337      |         | ThePower                          |
| 33416      | TEO     | Trust Eth reOrigin                |
| 33878      | BTCS    | Bitcoin Stake                     |
| 34952      | BTT     | ByteTrade                         |
| 36969      | AMA     | AMA                               |
| 37992      | FXTC    | FixedTradeCoin                    |
| 39321      | AMA     | Amabig                            |
| 42069      | FACT    | FACT0RN                           |
| 43028      | AXIV    | AXIV                              |
| 47803      | BAX     | BAX                               |
| 49262      | EVE     | evan                              |
| 49344      | STASH   | STASH                             |
| 52752      | CELO    | Celo                              |
| 54176      | OVER    | OverProtocol                      |
| 61616      | TH      | TianHe                            |
| 61888      | MORM    | Morpheum                          |
| 65536      | KETH    | Krypton World                     |
| 68291      | CERA    | CERA                              |
| 69420      | GRLC    | Garlicoin                         |
| 70007      | GWL     | Gewel                             |
| 73571      | SMN     | SELEMAN                           |
| 74617      | TAC     | Tacit                             |
| 77777      | ZYN     | Wethio                            |
| 83293      | QUBIC   | Qubic                             |
| 88888      | RYO     | c0ban                             |
| 99999      | WICC    | Waykichain                        |
| 100500     | HOME    | HomeCoin                          |
| 101010     | STC     | Starcoin                          |
| 104109     |         | Seed Hypermedia                   |
| 105105     | STRAX   | Strax                             |
| 111111     | KAS     | Kaspa                             |
| 121337     | KLS     | Karlsen                           |
| 123456     | SPR     | Spectre                           |
| 130822     | WBT     | WhiteBIT Coin                     |
| 140586     | BEX     | BEXChain                          |
| 161803     | APTA    | Bloqs4Good                        |
| 189189     | QTC     | Quantus Network                   |
| 190301     | LOCUS   | Locus Chain                       |
| 200625     | AKA     | Akroma                            |
| 200901     | BTR     | Bitlayer                          |
| 224433     | CONET   | CONET Holesky Network             |
| 246529     | ATS     | ARTIS sigma1                      |
| 251022     | AUTOX   | Autox Coin                        |
| 261131     | ZAMA    | Zama                              |
| 314159     | PI      | Pi Network                        |
| 333332     | VALUE   | Value Chain                       |
| 333333     | 3333    | Pi Value Consensus                |
| 424242     | X42     | x42                               |
| 440017     | @G      | Graphite                          |
| 534352     | SCR     | Scroll                            |
| 666666     | VITE    | Vite                              |
| 696365     | ICE     | Ice Network                       |
| 696969     | TXC     | TEXITcoin                         |
| 827166     |         | RGB on Bitcoin (mainnet)          |
| 827167     |         | RGB on Bitcoin (testnet)          |
| 828942     |         | RGB on Liquid (mainnet)           |
| 888888     | SEA     | Second Exchange Alliance          |
| 969696     | ISK     | Iskander Coin                     |
| 1048576    | AMAX    | Armonia Meta Chain                |
| 1171337    | ILT     | iOlite                            |
| 1313114    | ETHO    | Etho Protocol                     |
| 1313500    | XERO    | Xerom                             |
| 1712144    | LAX     | LAPO                              |
| 3924011    | EPK     | EPIK Protocol                     |
| 4151811    | DORK    | Dorkcoin                          |
| 4279885    | ANM     | Animica                           |
| 4346950    | BITFLASH | Bitflash                         |
| 4353123    | BBLU    | Bitcoin-Blu                       |
| 4392018    | MCSH    | MetaMask Cash Account             |
| 4741444    | HYD     | Hydra Token                       |
| 5063758    |         | Miden                             |
| 5249353    | BCO     | BitcoinOre                        |
| 5249354    | BHD     | BitcoinHD                         |
| 5264462    | PTN     | PalletOne                         |
| 5655640    | VLX     | Velas                             |
| 5718349    | WAM     | WAM Coin                          |
| 5718350    | WAN     | Wanchain                          |
| 5741564    | WAVES   | Waves                             |
| 5741565    | WEST    | Waves Enterprise                  |
| 6382179    | ABC     | Abcmint                           |
| 6517357    | CRM     | Creamcoin                         |
| 7171666    | BROCK   | Bitrock                           |
| 7562605    | SEM     | Semux                             |
| 7567736    | ION     | ION                               |
| 7777777    | FCT     | FirmaChain                        |
| 7825266    | WGR     | WGR                               |
| 7825267    | OBSR    | OBServer                          |
| 8163271    | AFS     | ANFS                              |
| 8163321    | BTCV    | Bitcoin-Value                     |
| 10000118   | OSMO    | Osmosis                           |
| 11259375   | LBR     | 0L                                |
| 15118976   | XDS     | XDS                               |
| 19000118   | SEI     | SEI                               |
| 20230101   | ROH     | Rooch                             |
| 20240430   | NLK     | NuLinkCoin                        |
| 20260424   | SOLEN   | Solen                             |
| 22000118   | DYDX    | Dydx                              |
| 22000119   | INJ     | Injective                         |
| 35600000   | AXX     | AtlasX Chain                      |
| 61717561   | AQUA    | Aquachain                         |
| 77777777   | AZT     | Aztecoin                          |
| 88888888   | HATCH   | Hatch                             |
| 91927009   | kUSD    | kUSD                              |
| 99999996   | GENS    | GENS                              |
| 99999997   | EQ      | EQ                                |
| 99999998   | FLUID   | Fluid Chains                      |
| 99999999   | QKC     | QuarkChain                        |
| 240079435  | ZORK    | Zork Network                      |
| 268435779  | MON     | Monad                             |
| 608589380  | FVDC    | ForumCoin                         |
| 1010101010 | FAIC    | Free AI Chain                     |
| 1179993420 |         | Fuel                              |
| 1179993421 | TTNC    | TakeTitan                         |
| 1179993431 | MTGBP   | MTGBP                             |
| 1179993441 | QFS     | Qfs                               |
| 1179993451 | RWA     | Asset Chain                       |
| 1179993461 | HXC     | HuaXia Chain                      |
| 1179993471 | AME     | AME Chain                         |
| 1347371864 | BTCX    | Bitcoin-PoCX                      |
| 1397511495 | SLUG    | SLUG                              |
| 1414421071 | TNZO    | Tenzro                            |
| 1869902945 | ATTO    | Atto                              |
| 1869902946 | CTA     | Crypterra                         |
| 1869902947 | SOST    | Sovereign Stock Token             |

## Libraries

- [BIP44-constants](https://www.npmjs.com/package/bip44-constants) ([source](http://github.com/bitcoinjs/bip44-constants)) JavaScript package with described coin types

## References

- [BIP-0044: Multi-Account Hierarchy for Deterministic Wallets](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki)

<!-- markdownlint-disable-file MD060 -->
