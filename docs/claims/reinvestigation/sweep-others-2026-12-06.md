# 24 件以外の機器への横断調査（2026-12-06）

利用者の指示：**「明確な矛盾」の 2 件（Sonos・Canary）と同じ脆弱性が、24 件に入っていないほかの機器にもないか**を、全データセットで調べる。外付けディスク（`/Volumes/QuarantData`）を接続して実施。

## 基準にしたパターン（Sonos／Canary）

2 つの条件の組み合わせ：

1. **観測**：機器が、識別子・認証情報・ファームウェアなどの中身を、**自社／ベンダのサーバーへ平文（HTTP など）で**送っている。
2. **文書**：そのベンダが、収録の時点で「**すべての通信（データ）を暗号化する**」と言い切っている。

この 2 つがそろって初めて「明確な矛盾」になる。片方だけなら矛盾とは言わない（24 件の調べ直しと同じ基準）。

## 調べた範囲と方法

- 母集団：7 データセット（CIC IoT 2022、YourThings、UNSW 2018、UNSW 2016、UNSW-IoTraffic、Deakin、IoT-23、Passive-Mode-Study）の全機器から、24 件に入っていない機器。機器一覧は `datasets/claims/hints-*.tsv`。
- 索引として、2026-11-22 の横断スイープ `datasets/claims/sweep-v3/`（機器ごとの平文バイト割合 `findings`、平文で出た識別子 `ids`、平文ダウンロード `dl`、プロトコル内訳 `flows`、TLS 姿勢 `tls`）を使った。
- **主張する観測は、本セッションで元データから tshark で取り直して確かめた**（下の表の「裏取り」＝自分で確認、「sweep-v3」＝スイープの記録の引用で本セッションでは未再確認）。
- 根拠は元のファイル名と時刻（UTC）で示す。YourThings は各パケットが 2 回入っている。

## A. ベンダ自身のサーバーへ平文で中身を送っていた機器（＝観測側は Sonos／Canary と同じ）

自分で tshark により確認したもの。

| 機器（データ） | MAC | 平文で送っていたもの | 相手・経路 | 根拠（ファイル・UTC） | 裏取り |
|---|---|---|---|---|---|
| **Ring Video Doorbell**（IoTraffic） | 88:4a:ea:31:66:9d | **HTTP Basic 認証**（ユーザ名＝MAC、パスワード＝32 桁 hex トークン） | `fw.ring.com:80` POST `/doorbots_api/dings` | `pcaps/RingDoorBell_884aea31669d.pcap` 2017-03-24 06:46:10.754842Z ほか 3 回 | 裏取り（値は quarant-results） |
| **Ring Video Doorbell**（YourThings） | 00:1d:c9:23:f6:00 | 同じ形の Basic 認証 | `vod.ring.com:80` GET `/doorbots_api/vod/ready`（13985 回）、`fw.ring.com` ほか | `eth1-20180320.0000.1521522000` @1864 ほか | sweep-v3（形は裏取りと同型） |
| **Belkin WeMo**（Switch／Motion Sensor／Link／Crock-Pot）（YourThings） | 08:86:3b:70:d7:39 ほか 3 台 | 機器の **MAC**（クエリ）。ファーム本体は `.bin.gpg`（GPG 暗号化）だが**伝送路は HTTP 平文** | `fw.xbcs.net:80` GET `/wemo/owrt/WeMo_WW_*.bin.gpg?mac=...`／`devices.xbcs.net:8899` PUT ログ（本文に MAC） | `eth1-20180321.1855.1521676500`（4 台とも） | 裏取り |
| **Home Eye Camera**（CIC） | 34:75:63:73:f3:36 | **撮影した写真（JPEG）そのもの**と、**Aliyun OSS のアクセスキー ID**（`Authorization: OSS`） | `xyxcamera.oss-cn-hongkong.aliyuncs.com:80` PUT `/AYS-098611-PBLKR/photos/...jpg` | `1-Power/.../Home Eye Camera/POWER/homeeyecamPOWER_1.pcap` @25 ほか | 裏取り（キーは quarant-results） |
| **Borun Camera**（CIC） | c0:e7:bf:0a:79:d1 | **デバイス ID（`dev_id:49833595`）とファーム版（`version:2060309`）**（base64 で戻せる） | `ipcupdate.av380.net:80` GET `/?param=<base64>`／`rapi.av380.net:8002` POST `/url/belong`（`deviceid`） | `1-Power/.../Borun Camera/POWER/boruncamPOWER_1.pcap` @107 | 裏取り |
| **HeimVision Camera**（CIC） | 44:01:bb:ec:10:4a | **device_id と MAC** | `esd.closeli.com:80` POST `/lookup/v6/assignRelayIp`（`form:device_id`、`id-mac`） | `1-Power/.../HeimVision Camera/POWER/heimvisioncamPOWER_1.pcap` @62 | 裏取り |
| **Amcrest Camera**（CIC） | 9c:8e:cd:1d:ab:9f | **デバイス ID**（heartbeat） | `54.205.158.199:8802` GET `/heartbeat/device/{id}`／`dh.amcrestsecurity.com:80` GET `/readbinfile.html` | `1-Power/.../Amcrest/POWER/amcrestcamPOWER_1.pcap` @137、`2-Idle/..._Idle.pcap` @22 | 裏取り |

**注記**
- Ring は、平文で流れたのが**ログイン用の認証情報そのもの**（傍受すれば機器のクラウド API になりすませる）で、相手は Ring 自身のサーバー。24 件の Canary（Canary 自身のサーバーへの平文 HTTP）と同じか、それより強い観測。
- Home Eye は、**写真の中身**が平文 HTTP で中国本土／香港の OSS に上がり、しかも**ストレージのアクセスキー ID が平文**。24 件の SimCam（人の写った画像を平文 HTTP でクラウドへ）と同じ形。
- WeMo は、ファーム本体は GPG で暗号化されているので「ファームの中身が平文」ではない。平文なのは**伝送路（HTTP）と MAC**。Sonos（ファームを平文 HTTP で取得）とは質が違う。

## B. 同じ形だが本セッションでは未再確認（sweep-v3 の記録）

索引（sweep-v3）には出ているが、本セッションで元データから取り直していないもの。主張としては「未確認（スイープの記録による）」。

| 機器（データ） | 平文で送っていたもの | 相手 |
|---|---|---|
| Insteon Camera／Hub Pro（UNSW 2016、YourThings） | MAC と シリアル（`mac`、`sn`） | `connect.insteon.com:80` GET `/setinfo.asp`（4055 回） |
| TP-Link NC220 カメラ（UNSW 2016、IoTraffic） | deviceid、x-token、AWSELB クッキー | `*-relay.tplinkcloud.com:80` POST `/relayservice` |
| Pix-Star フォトフレーム（UNSW 2016・2018、Deakin、IoTraffic） | MAC（`usr`） | `iptime.pix-star.com:80` GET `/iptime` |
| Bose SoundTouch 10（YourThings） | MAC（32 桁） | `bose.vtuner.com:80`（第三者の音楽ディレクトリ） |
| Logitech Harmony Hub（YourThings） | uuid、clientId（＝MAC） | `*.pubnub.com:80`、`svcs.myharmony.com:80` |
| Samsung スマート TV（YourThings） | ファーム（`.dat`）を平文で取得 | `otn.samsungcloudcdn.com:80` |
| DreamGlass Air ヘッドセット（PMS） | token、uid、MAC、シリアル | `*.hpplay.cn:80`、`dw.xiongning.online:80` |
| Tuya 系の不明機器（UNSW 2018） | gwId（＝MAC） | `a.tuyaus.com:80`、MQTT `:1883` 平文 |

## C.「同じ脆弱性」に当てなかったもの（除外の理由）

- **第三者の広告・計測クッキー**（`doubleclick`、`demdex`、`nfl.com`、Netflix の `appboot` など。Samsung スマート TV・Roku・Sony BRAVIA TV・Samsung スマートモニタで多数）：これは機器ベンダの送信ではなく、載っているアプリ／コンテンツ側の通信。最も限定的な読みでは、機器ベンダの「暗号化」主張の対象にならない。
- **CA 証明書・CRL の平文取得**（D-Link DCS-8000LH の `mydlink.com` の `ca-bundle.crt` など）：設計上 HTTP で配る既知の例外（24 件の Withings・Sonos の CA ストアと同じ扱い）。
- **標準 CDN の OTA**（Google Chromecast／Home の `gvt1.com`、NVIDIA Shield の OTA、Lutron Caseta の S3 の `.bin`）：暗号化済みか、ベンダ主張との照合が要るため、観測だけでは矛盾にしない。

## D. 平文なし（TLS のみ）＝ ネガティブ

同じデータセットの同種の機器でも、平文で識別子を出していなかったもの：**Luohe Camera、ArloQ Camera、Arlo Basestation Camera、Netatmo Camera**（いずれも CIC、HTTP の中身は接続確認のみ）。同じカメラでも挙動が分かれることの証拠として残す。

## 文書照合（＝「明確な矛盾」にするための条件）— 2026-12-06 に Wayback で実施

「明確な矛盾」と言うには、**収録の時点でベンダが「すべての通信を暗号化する」と言い切っていた**ことを当時の文書で確かめる必要がある（Sonos・Canary はこれを確かめた）。前回は `web.archive.org` がこの環境から遮断されていたが、**Claude in Chrome（ブラウザ拡張）を接続して Wayback を読み**、観測側が強い機器のベンダ文書を収録時点基準で照合した。短い引用は原文のまま。

| ベンダ（機器） | 読んだ文書（保存日） | 伝送の暗号化についての記述 | 判定 |
|---|---|---|---|
| **Ring**（Doorbell） | Ring Privacy Notice（施行 2018-05-25、保存 2018-07-21、`eu.ring.com/pages/privacy`） | 「How We Protect Personal Information」は "administrative, technical and physical safeguards" の**一般的表現のみ**。暗号化・TLS・転送中の暗号化に**触れていない** | **公式文書に記載なし**（当時 FAQ／マーケの「転送中は暗号化」断言は未確認） |
| **Belkin WeMo** | Belkin Privacy Policy（更新 2018-05-18、保存 2018-06-11、`belkin.com/us/privacypolicy`） | Security 節に「the transmission of information via the Internet is **not 100% secure**」と**明示的に否定** | **矛盾なし**（記載なし／むしろ一致。平文 MAC と整合） |
| **Insteon**（Camera／Hub Pro） | Insteon Privacy Policy（施行 2019-05-15、保存 2019-08-17。**収録 2016 当時版は未取得**） | 「we **cannot ensure or warrant the security** of any information you transmit to us or receive from us」と**明示的に免責** | **矛盾なし**（記載なし）。ただし収録時点版は未確認 |
| **Amcrest**（Camera） | Amcrest Privacy Policy（保存 2021-09-18、収録とほぼ同時期） | 「Internet data transmissions **cannot be guaranteed to be 100% secure**」と**明示的に否定**。しかも対象は「website」 | **矛盾なし**（記載なし） |
| **TP-Link**（NC220 カメラ） | 収録時点（2016）の当時文書を Wayback で**辿れず** | — | **未確認**（当時文書が見つからない） |
| **HeimVision**（closeli 系） | 公式のプライバシー文書が見つからず。報道・第三者記事のみ | 転送中の暗号化を述べた一次資料なし | **未確認** |
| **Borun / V380**（av380.net） | V380 Pro のストア記載・マーケ | 「enhanced data security」という**評価の言葉のみ**（方法を書かない） | **判断不能** |
| **Home Eye**（xyxcamera） | 公式文書が見つからず（無名の OEM） | — | **未確認** |

**この照合で分かったこと**

- 観測が強い機器でも、**どのベンダも「すべての通信を暗号化する」とは言い切っていない**。Ring は一般的な保護措置の記述のみ、Belkin・Insteon・Amcrest はむしろ「インターネットの伝送は 100% 安全ではない／保証できない」と**明示的に免責**していた。
- つまり **24 件の外に新たな「明確な矛盾」は増えない**。Sonos・Canary が「明確な矛盾」になったのは、平文の観測があっただけでなく、**ごく少数だけが持つ「全通信を暗号化」という言い切り**があったからだ、という 24 件の結論を裏づける結果になった。
- 中国系の無名カメラ（HeimVision／Borun／Home Eye）と TP-Link は、収録時点の一次文書が見つからない（または評価語のみ）ので **未確認／判断不能**。資料が見つからないことを新規性の根拠にはしない。

## まとめ

- **観測のレベルでは、Sonos／Canary と同じ「自社サーバーへ平文で中身を送る」機器が、24 件の外にも複数ある**ことを元データから確かめた：**Ring（平文の認証情報）、Home Eye／Borun／HeimVision／Amcrest（カメラの識別子・写真・鍵）、WeMo（平文 HTTP と MAC）**。とくに Ring（認証情報そのもの）と Home Eye（写真＋ストレージのキー）は、24 件の Canary・SimCam と同格かそれ以上に強い観測。
- **ただし文書照合（Wayback、収録時点基準）では、確認できたどのベンダも「全通信を暗号化」とは言っていない**。むしろ複数が「100% 安全ではない」と明示的に免責。**新たな「明確な矛盾」は見つからなかった**。
- 結論：**観測＝確定／文書照合＝実施済み**。判定は 機器により「公式文書に記載なし（矛盾なし）」「未確認」「判断不能」。これは「平文の通信は広く観測されるが、“全暗号化” と断言する文書を持つのは Sonos・Canary のようなごく一部」という 24 件の知見を補強する。

## 使ったファイル

- 索引：`datasets/claims/sweep-v3/report-part{1,2,3}/{findings,ids,dl,flows,tls}.tsv`、`hints-*.tsv`
- 裏取りした元データ（外付けディスク）：`raw/unsw-iotraffic/pcaps/RingDoorBell_884aea31669d.pcap`、`yt-extract/20180321/2018/03/21/eth1-20180321.1855.1521676500`、`raw/cic-iot-2022/1-Power/Cameras/*/POWER/*.pcap`
- 認証情報（Ring の Basic 認証、Home Eye の OSS キー）は非公開の `quarant-results/claims/sweep-credentials.md`（2026-12-06 の節）。
