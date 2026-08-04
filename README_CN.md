# php-lsvid

[English](./README.md) | **繁體中文**

**為 SPIFFE 工作負載身分打造的巢狀 LSVID（Lightweight SVID）身分鏈** —— 簽署、
擴展、驗證自給自足的巢狀 JWS token，將端對端的加密身分鏈帶過每一個服務跳點。

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
![PHP](https://img.shields.io/badge/PHP-%5E8.1-777bb4)
![Latest](https://img.shields.io/badge/release-v1.0.0-green)

LSVID 是一種精簡、類 JWS 的 token，以工作負載的 **X.509-SVID 私鑰**鑄造，並在
`x5c` header 中攜帶葉憑證（DER），因此任何持有 SPIFFE 信任 bundle 的驗證方都能
**不需網路往返**即完成驗證。每一跳都把收到的 token **巢狀**包進自己用 SVID 簽的
新 token，形成可驗證的鏈 `L0 → L1 → L2 → …`，精確記錄請求由哪些工作負載轉發、
以及轉發給誰。

```
Gateway  鑄造  L0 (iss=gateway,  aud=worker)
  Worker 擴展 L1 (nested=L0, iss=worker,  aud=worker)
    Filter 擴展 L2 (nested=L1, iss=worker, aud=order-service)
      Order-Service 驗證整條鏈 L0 → L1 → L2
```

---

## 目錄

- [安裝](#安裝)
- [環境需求](#環境需求)
- [核心元件](#核心元件)
- [快速開始](#快速開始)
- [SVID readers](#svid-readers)
- [重放防護](#重放防護)
- [協程本地 context](#協程本地-context)
- [PSR-15 中介層](#psr-15-中介層)
- [安全模型](#安全模型)
- [Token 格式](#token-格式)
- [測試](#測試)
- [授權](#授權)

---

## 安裝

```bash
composer require sdpm-lab/php-lsvid
```

## 環境需求

| 需求 | 版本 |
|---|---|
| PHP | `^8.1` |
| `ext-openssl` | * |
| `ext-json` | * |

選用（僅 PSR-15 中介層需要）：`psr/http-server-middleware`、`psr/http-message`、
`psr/http-factory`。

---

## 核心元件

| 類別 | 職責 |
|---|---|
| `LSVIDSigner` | 鑄造 L0（`createBase`）並擴展成 L1/L2/…（`extend`），使用當前 SVID 金鑰。 |
| `LSVIDValidator` | 驗證 raw token：簽章、`x5c` 對信任 bundle、時序 claims、鏈連續性、信任域、重放。 |
| `LSVID` | 不可變的已解析 token —— `chain()`、`issuer()`、`audience()`、`expiresAt()`，以及以 `->raw` 取得的 compact 字串。 |
| `SvidReader`（介面） | 提供工作負載當前的 X.509-SVID 材料給 signer/validator。 |
| `FileSvidReader` / `WorkloadSvidReader` | 檔案系統版與 SPIRE Workload API 版的 reader 實作。 |
| `JtiReplayCache` | 行程內 `jti` 重放防護。 |
| `LSVIDContext` | 當前處理中 token 的協程本地儲存。 |
| `Middleware\LSVIDMiddleware` | 驗證入站 `X-LSVID` header 的 PSR-15 中介層。 |

所有類別皆位於 `SDPMlab\LSVID\` 命名空間。

---

## 快速開始

### 1. 提供一個 `SvidReader`

signer 與 validator **從不快取金鑰材料** —— 每次操作都從 `SvidReader` 讀取
**當前**主要 X.509-SVID，因此 SVID 輪換完全透明。reader 回傳：

```php
interface SvidReader
{
    /**
     * @return array{
     *     spiffe_id: string, trust_domain: string,
     *     cert_pem: string, key_pem: string, bundle_pem: string,
     *     hint: string, updated_at: int,
     * }|null
     */
    public function readX509Primary(): ?array;
}
```

把 `FileSvidReader` 指向由 SPIFFE watcher 保持新鮮的 PEM 檔：

```php
use SDPMlab\LSVID\FileSvidReader;

$reader = new FileSvidReader(
    certPath:   '/tmp/spiffe-shared/svid.pem',
    keyPath:    '/tmp/spiffe-shared/svid_key.pem',
    bundlePath: '/tmp/spiffe-shared/bundle.pem',
);
```

### 2. 鑄造 base token（L0）

```php
use SDPMlab\LSVID\LSVIDSigner;

$signer = new LSVIDSigner($reader);           // 預設 TTL 1800s、憑證到期緩衝 60s

$l0 = $signer->createBase(
    audience: 'spiffe://zt.local/php-worker', // 必填：下一跳 SPIFFE ID → aud
    subject:  'spiffe://zt.local/php-gateway',// 選填；預設為 signer SVID
    extraClaims: ['route' => 'OrderCreateRequestedEvent'],
);

$rawToken = $l0->raw;                          // 放上線傳輸的 compact 字串
```

### 3. 於每一跳擴展（L1、L2、…）

```php
$l1 = $signer->extend(
    priorRawToken: $inboundRawToken,           // 這一跳收到的 token
    audience:      'spiffe://zt.local/order-service',
);

$next = $l1->raw;
```

### 4. 於接收端驗證

```php
use SDPMlab\LSVID\LSVIDValidator;

$validator = new LSVIDValidator(
    reader:      $reader,                       // 提供信任 bundle
    trustDomain: 'zt.local',                    // 強制每個 claim 皆為 spiffe://zt.local/
);

$lsvid = $validator->validate(
    $rawToken,
    expectedAudience: 'spiffe://zt.local/order-service',
);

$lsvid->level();       // 2  → L0 + 兩次擴展
$lsvid->issuer();      // 最外層 iss
$lsvid->chain();       // [L0, L1, L2] 的 LSVID 物件，root-first
foreach ($lsvid->chain() as $lvl) {
    printf("%s → %s\n", $lvl->issuer(), $lvl->audience());
}
```

驗證失敗會擲出 `LSVIDException`。

---

## SVID readers

**`FileSvidReader`** —— 讀取 `cert`、`key`、`bundle` PEM 檔（例如 SPIFFE watcher
輪換的共享記憶體檔）。任一檔案缺失或為空則回傳 `null`。

**`WorkloadSvidReader`** —— 直接透過 UDS 從 SPIRE Agent Workload API 取得主要
X.509-SVID。在協程內外皆可運作（從非協程 scope 呼叫時會自動包一層 OpenSwoole
scheduler）：

```php
use SDPMlab\LSVID\WorkloadSvidReader;

$reader = WorkloadSvidReader::fromWorkloadAPI(
    'unix:/run/spire/sockets/agent.sock',
    timeout: 10.0,
);
```

**自訂** —— 實作 `SvidReader::readX509Primary()` 即可從任意來源取得 SVID（Vault、
記憶體快取、測試 fixture）。回傳格式須與規格完全一致。

---

## 重放防護

把 `JtiReplayCache` 傳給 validator，即可拒絕任何已見過的 `jti`：

```php
use SDPMlab\LSVID\JtiReplayCache;

$cache = new JtiReplayCache(maxEntries: 4096);

$validator = new LSVIDValidator(
    reader:      $reader,
    jtiCache:    $cache,
    trustDomain: 'zt.local',
);
```

此快取會依每個 token 的 `exp` 回收過期項目，因此無需外部儲存即可保持有界。它是
**行程內（per-process）**的 —— 多 worker 部署時，請以共享儲存（以 `jti` 為 key）
支撐重放偵測。

---

## 協程本地 context

`LSVIDContext` 把當前處理中的 token 存於協程本地儲存（自動偵測 OpenSwoole /
Swow，在純 CLI 或 PHPUnit 下退回 static），因此單一 worker 內的並發請求不會互相
覆蓋：

```php
use SDPMlab\LSVID\LSVIDContext;

LSVIDContext::set($inboundRawToken);
try {
    // 下游任何操作 —— 例如 extend() —— 都能讀到當前 token：
    $current = LSVIDContext::current();
} finally {
    LSVIDContext::clear();
}
```

---

## PSR-15 中介層

`LSVIDMiddleware` 驗證入站 `X-LSVID` header，並將解析結果掛到 request 屬性
（`lsvid`、`lsvid.issuer`、`lsvid.subject`）：

```php
use SDPMlab\LSVID\Middleware\LSVIDMiddleware;

$app->add(new LSVIDMiddleware(
    validator:        $validator,
    responseFactory:  $responseFactory,   // PSR-17 ResponseFactoryInterface
    required:         true,                // header 缺失時回 401
    expectedAudience: getenv('SPIFFE_ID'),
    headerName:       'X-LSVID',
));
```

header 缺失時回 `401`（當 `required`），驗證失敗時回 `403` 並帶 JSON 錯誤內容。

---

## 安全模型

- **由授權方控制的 claims。** signer 一律自行設定 `iss`、`sub`、`aud`、`iat`、
  `exp`、`nbf`、`jti`、`nested`。呼叫端對這些保留 key 傳入的任何值都會被**靜默
  剝除** —— 呼叫端無法偽造身分、有效期或重放識別碼。`nbf` 只能透過明確的
  `notBefore` 參數設定。
- **自給自足的驗證。** 每一層在 JOSE `x5c` header 中內嵌自己的葉憑證（DER）；
  validator 先以 SPIFFE **信任 bundle** 驗證該葉憑證，再驗簽章 —— 不需金鑰分發。
- **輪換安全。** signer 與 validator 每次操作都從 `SvidReader` 讀取當前 SVID，
  絕不跨輪換快取私鑰。若憑證距到期在 `certExpiryGraceSeconds`（預設 60s）內，
  signer 會拒絕簽章。
- **鏈連續性。** 每個擴展層所巢狀的 token，其 `aud` 必須等於外層的 `iss`；斷鏈
  即擲出例外。
- **信任域釘定。** 設定 `trustDomain` 後，每一層的 `iss`/`sub`/`aud` 都必須以
  `spiffe://{trustDomain}/` 開頭。
- **時序檢查。** `iat`/`exp`/`nbf` 以可設定的 `clockSkewSeconds`（預設 30s）
  檢查；`requireNbf` 可讓 `nbf` 成為必填。
- **有界解析。** `LSVID::parse()` 限制巢狀深度（預設 16），使畸形或惡意 token
  無法耗盡呼叫堆疊。

---

## Token 格式

一個 raw LSVID 是三段 base64url —— `header.payload.signature` —— 類似 JWS
compact 序列化，其中：

- **Header**：`typ: "LSVID"`、`alg`（`ES256`/`RS256`，依 SVID 金鑰推導）、以及
  攜帶 signer 葉憑證（DER）的 `x5c`。
- **Payload**：保留 claims `iss`、`sub`、`aud`、`iat`、`exp`、`nbf`、`jti`，於
  L1+ 另有 `nested`（前一層的完整 raw token），再加上任何非保留的 `extraClaims`。
- **Signature**：以 SVID 私鑰對 `base64url(header) . "." . base64url(payload)`
  簽章。

---

## 測試

```bash
composer install
vendor/bin/phpunit
```

測試套件（`tests/LSVID/`）涵蓋簽署、解析、完整驗證、遭竄改／過期／重放／跨域
token 的負向矩陣、重放快取，以及協程 context 隔離。

---

## 授權

[Apache-2.0](./LICENSE) —— Copyright 2026 SDPM Lab, National Kaohsiung Normal
University。
