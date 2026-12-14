# 導入手順

自分の組織の GCP プロジェクトに一式を置くまでの手順。上から順に実行すれば動く。
実際にこの通りに構築した記録から起こしてある（踏んだ落とし穴も各所に書いた）。

かかる費用: Cloud Run は使った時間だけ（回覧程度なら無料枠に収まる）。
Cloud KMS の鍵が月に数セント。記録メールを使うなら送信サービスの無料枠。
⚠**認定タイムスタンプ局と AATL 証明書を使う場合だけ**、別途費用がかかる。

前提: `gcloud` がインストール済み・課金が有効な GCP プロジェクト・Python 3.11 以上。

以下、`<プロジェクト>` `<リージョン>` は自分のものに読み替える（例: `asia-northeast1`）。

## 1. API を有効にする

```powershell
gcloud services enable `
  run.googleapis.com drive.googleapis.com secretmanager.googleapis.com `
  cloudkms.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com `
  --project <プロジェクト>
```

## 2. アプリが名乗るサービスアカウントを作る

```powershell
gcloud iam service-accounts create drive-qr-sign --project <プロジェクト> `
  --display-name "drive-qr-sign"
```

このアカウントは**鍵ファイルを持たない**。Cloud Run の実行 ID として紐づけるだけで、
Drive にはこのアドレスを書類ごとに共有して届かせる（→ 6章）。

## 3. Google ログイン（OAuth クライアント）

コンソールでの手作業。API では作れない。

1. 「API とサービス」→「OAuth 同意画面」を設定（外部・本番環境）
   - スコープは `openid` `email` `profile` だけ。⚠**Drive のスコープを足さない**。
     足すと署名者に「確認されていないアプリ」の警告が出て、導入できる組織が激減する
2. 「認証情報」→「OAuth クライアント ID」→ 種類=ウェブアプリ
3. リダイレクト URI に2つ入れる
   - `http://localhost:8765/oauth2/callback`（手元の開発用）
   - `https://<サービス名>-<プロジェクト番号>.<リージョン>.run.app/oauth2/callback`（本番）

   本番 URL はデプロイ前に分かる。いまの Cloud Run は
   `https://<サービス名>-<プロジェクト番号>.<リージョン>.run.app` 形式で、
   プロジェクト番号は `gcloud projects describe <プロジェクト> --format="value(projectNumber)"` で引ける。
   サービス名を `drive-qr-sign` にするなら、この時点で確定している
4. JSON をダウンロードして `secrets/oauth-client.json` に置く

## 4. 署名鍵（Cloud KMS）と証明書

```powershell
gcloud kms keyrings create drive-qr-sign --location <リージョン> --project <プロジェクト>
gcloud kms keys create signing --location <リージョン> --keyring drive-qr-sign `
  --purpose asymmetric-signing --default-algorithm rsa-sign-pkcs1-3072-sha256 `
  --project <プロジェクト>
gcloud kms keys add-iam-policy-binding signing --keyring drive-qr-sign --location <リージョン> `
  --member "serviceAccount:drive-qr-sign@<プロジェクト>.iam.gserviceaccount.com" `
  --role roles/cloudkms.signerVerifier --project <プロジェクト>

python tools\make_kms_cert.py `
  projects/<プロジェクト>/locations/<リージョン>/keyRings/drive-qr-sign/cryptoKeys/signing/cryptoKeyVersions/1 `
  --out secrets\kms-cert.pem --common-name "〇〇組合 署名" --organization "〇〇組合"
```

⚠鍵は KMS から出てこないので、**証明書の自己署名も KMS に頼んでいる**。
⚠自己署名なので Acrobat の署名パネルには「信頼されていない」警告が出る。
消すには AATL 掲載の認証局の証明書が要るが、**AATL は鍵を FIPS ハードウェアに置くことを
要求する**ので、その場合は KMS ではなく CA のクラウド署名サービスに預ける形になる
（`kms.py` を差し替える。署名の実体は `async_sign_raw` の1メソッドしかない）。

## 5. 設定を Secret Manager に入れてデプロイ

署名者名簿を書く（メールアドレス → 役職。役職 null の人はサイレント署名）:

```json
{ "kumiaicho@example.com": "組合長", "sanji@example.com": "参事", "kanji@example.com": null }
```

```powershell
# 秘密の値（QR の署名鍵とセッションの鍵）は推測できない値を作る。
# ⚠パイプで渡さず、改行なしのファイルに書いてから入れること（次の警告を参照）
python -c "import secrets;open('qr.txt','w',newline='').write(secrets.token_urlsafe(32))"
python -c "import secrets;open('sess.txt','w',newline='').write(secrets.token_urlsafe(32))"
gcloud secrets create drive-qr-sign-qr-secret --data-file=qr.txt --project <プロジェクト>
gcloud secrets create drive-qr-sign-session-secret --data-file=sess.txt --project <プロジェクト>
Remove-Item qr.txt, sess.txt
gcloud secrets create drive-qr-sign-signers --data-file=signers.json --project <プロジェクト>
gcloud secrets create drive-qr-sign-oauth-client --data-file=secrets\oauth-client.json --project <プロジェクト>
gcloud secrets create drive-qr-sign-signing-cert --data-file=secrets\kms-cert.pem --project <プロジェクト>

# 実行サービスアカウントに読み取りを許す（5つとも）
foreach ($s in "qr-secret","session-secret","signers","oauth-client","signing-cert") {
  gcloud secrets add-iam-policy-binding drive-qr-sign-$s --project <プロジェクト> `
    --member "serviceAccount:drive-qr-sign@<プロジェクト>.iam.gserviceaccount.com" `
    --role roles/secretmanager.secretAccessor
}

```

⚠**秘密の値に改行を混ぜない**。`python -c "print(...)" | gcloud ... --data-file=-` で作ると、
値の末尾に改行が入る（PowerShell 経由だと `CR CR LF` が付く）。アプリは環境変数を生のまま
受け取るので、QR を作る側が `.strip()` していると HMAC が食い違い、
署名ページが **403「この URL は無効です」** で開かなくなる。
すでに作ってしまった場合は、改行を落とした版を新しいバージョンとして足す:

```powershell
gcloud secrets versions access latest --secret drive-qr-sign-qr-secret --project <プロジェクト> `
  | ForEach-Object { $_.Trim() } | Set-Content -NoNewline -Path fixed.txt
gcloud secrets versions add drive-qr-sign-qr-secret --data-file=fixed.txt --project <プロジェクト>
Remove-Item fixed.txt
```

⚠**新しいプロジェクトでは、`--source` のデプロイに Cloud Build の権限を足す必要がある**。
既定のコンピュート サービスアカウントに Editor が付かなくなったため、そのままだと
`does not have storage.objects.get access ... forbidden` でビルドが始まらない:

```powershell
$num = gcloud projects describe <プロジェクト> --format="value(projectNumber)"
gcloud projects add-iam-policy-binding <プロジェクト> `
  --member "serviceAccount:$num-compute@developer.gserviceaccount.com" `
  --role roles/cloudbuild.builds.builder --condition=None
```

```powershell
gcloud run deploy drive-qr-sign --source . --project <プロジェクト> --region <リージョン> `
  --service-account drive-qr-sign@<プロジェクト>.iam.gserviceaccount.com `
  --allow-unauthenticated --max-instances=1 `
  --set-secrets "QR_SECRET=drive-qr-sign-qr-secret:latest,SESSION_SECRET=drive-qr-sign-session-secret:latest,SIGNERS_JSON=drive-qr-sign-signers:latest,OAUTH_CLIENT_JSON=drive-qr-sign-oauth-client:latest,SIGNING_CERT_PEM=drive-qr-sign-signing-cert:latest" `
  --set-env-vars "SIGNING_KEY_KMS=projects/<プロジェクト>/locations/<リージョン>/keyRings/drive-qr-sign/cryptoKeys/signing/cryptoKeyVersions/1,PUBLIC_ORIGIN=https://<デプロイ後のURL>"
```

`TSA_URL` を省くと、無料の TSA を DigiCert → Sectigo → freeTSA の順に試す。替えるときはカンマ区切りで並べる
（`--set-env-vars` の中ではカンマが区切りになるので、`^;^` で区切り文字を替えて渡す:
`--update-env-vars "^;^TSA_URL=http://timestamp.digicert.com,http://timestamp.sectigo.com"`）。

⚠**`--max-instances=1` を外さない**。読んで→署名して→書き戻す、のあいだに別の人の
署名が入ると上書きしてしまうため、書類ごとの鍵で1人ずつ通している。この鍵は
プロセス内でしか効かない（→ README の「同時に押されたときの上書き」）。

⚠**`--allow-unauthenticated` が要る**。署名者は Google でログインするが、それはアプリ側の
仕組みであって Cloud Run の IAM ではない。ここを閉じると誰も署名ページに来られない。

⚠**組織で「ドメイン制限共有」が効いていると、`--allow-unauthenticated` は警告だけ出して失敗する**。
デプロイ自体は成功するが `Setting IAM policy failed` と出て、`allUsers` が付かないまま公開されない。
Google Workspace の組織は既定でこの制約（`iam.allowedPolicyMemberDomains`）が入っていることがある。
**このプロジェクトに限った例外**を1つ置いて解く（組織全体には触らない）:

```powershell
@"
constraint: constraints/iam.allowedPolicyMemberDomains
listPolicy:
  allValues: ALLOW
"@ | Set-Content -Path drs.yaml
gcloud resource-manager org-policies set-policy drs.yaml --project <プロジェクト>
Remove-Item drs.yaml
# 反映に1〜2分かかる。そのあとで
gcloud run services add-iam-policy-binding drive-qr-sign --region <リージョン> --project <プロジェクト> `
  --member=allUsers --role=roles/run.invoker
```

例外を置く先は、**このアプリだけが入っているプロジェクト**にする。既存の業務プロジェクトに
相乗りさせると、そのプロジェクト全体で組織外への権限付与が解禁されてしまう。

デプロイの出力に本番 URL が出る。3章で登録した URI と一致していることを確認する
（一致していれば `PUBLIC_ORIGIN` の入れ直しも再デプロイも要らない）。

## 6. 書類を用意して回覧する

```powershell
python tools\build_document.py <書類.typ> --out out\document.pdf
```

Typst の書類に押印枠のアンカーを置いておくと、その座標に空の署名フィールドが入り、
QR も焼き込まれる（書き方は README「PDF が署名欄を自己記述する」）。

できた PDF を Drive に置き、**「回覧中」フォルダを作って、そのフォルダを
サービスアカウント（`drive-qr-sign@...`）と署名者に共有する**。
回覧が終わったら書類をフォルダから出す。それが共有の解除になる。

⚠Drive の「アクセスの有効期限」では代替できない。期限を付けられるのは
reader / commenter だけで、書き戻しに writer が要るこのアプリの共有には付かない。

## 7. 記録メール（任意・勧める）

署名した本人へ、署名済み PDF のハッシュ入りの控えを送る。狙いは通知ではなく、
**アプリの外に、こちらが消せない記録を作ること**（→ README「署名の記録は、アプリの外にも残す」）。

送信サービス（Resend）を使う場合:

```powershell
python tools\setup_resend_domain.py <ドメイン> --zone <Cloud DNSのゾーン> --dns-project <プロジェクト> --apply
gcloud secrets create drive-qr-sign-resend-key --data-file=secrets\resend-api-key.txt --project <プロジェクト>
# デプロイに足す
#   --update-secrets "RESEND_API_KEY=drive-qr-sign-resend-key:latest"
#   --update-env-vars "NOTICE_SENDER=〇〇組合 <no-reply@example.com>"
```

⚠API キーは**送信権限だけ**のものにする。漏れてもできるのはメールを出すことだけで、
Drive にも受信箱にも届かない。

### 送信ドメインに DMARC を置く

⚠**これを飛ばすと、記録メールが迷惑メールに入る。** 実際に入った。

送信サービスが提示する DNS レコードのうち、DMARC は「任意」「推奨」の扱いで出てくることが多い。
だが DKIM と SPF だけではポリシーが無い状態で、Gmail は新しい送信ドメインをまず疑う。
控えが迷惑メールに落ちると、**署名者の手元に記録が残る**という記録メールの狙いが立たない。

```
TXT  _dmarc.<送信サブドメイン>  v=DMARC1; p=none;
```

⚠**置き場所を間違えない。** 送信サービスは `_dmarc`（＝**組織ドメイン直下**）を提示してくることがある。
それを入れると、そのドメイン全体——業務用のメールを含む——にポリシーが乗る。

DMARC は `_dmarc.<From のドメイン>` を先に引き、無ければ組織ドメインへ落ちる（RFC 7489）。
つまり送信を `send.example.com` のようなサブドメインに閉じているなら、**`_dmarc.send` に置けば
そのサブドメインにだけポリシーが付く**。既存のメール設定には触らずに済む。

`p=none`（監視のみ）で足りる。DKIM の署名ドメインが From と揃っていれば DMARC は pass する。

## 7.5 押したらすぐ返す（任意・勧める）

何もしなければ、署名ボタンを押してから署名・タイムスタンプ・書き戻しが終わるまで
（5秒前後、一覧からまとめて押せば件数ぶん）画面が待つ。Cloud Tasks のキューを置くと、
押した瞬間に受け付けだけ返し、署名は後ろで1件ずつ行う。画面を閉じても最後まで押される。
押せなかったときは本人へメールで知らせる（7. の記録メールが要る）。

費用は Cloud Tasks の無料枠（月100万回）に収まる。

```powershell
gcloud services enable cloudtasks.googleapis.com --project <プロジェクト>

# ⚠同時実行は1にする。署名どうしが重ならないようにするため。
# やり直しの回数（5）はアプリ側の MAX_ATTEMPTS と揃える
gcloud tasks queues create drive-qr-sign --location <リージョン> --project <プロジェクト> `
  --max-concurrent-dispatches=1 --max-attempts=5 --min-backoff=5s --max-backoff=60s

$sa = "drive-qr-sign@<プロジェクト>.iam.gserviceaccount.com"
# 予約を積む権限と、呼び返すときに自分の名前でトークンを付ける権限
gcloud tasks queues add-iam-policy-binding drive-qr-sign --location <リージョン> --project <プロジェクト> `
  --member "serviceAccount:$sa" --role roles/cloudtasks.enqueuer
gcloud iam service-accounts add-iam-policy-binding $sa --project <プロジェクト> `
  --member "serviceAccount:$sa" --role roles/iam.serviceAccountUser

# ⚠--set-env-vars ではなく --update-env-vars。set は今ある環境変数を全部置き換える
gcloud run services update drive-qr-sign --region <リージョン> --project <プロジェクト> `
  --update-env-vars "TASKS_QUEUE=projects/<プロジェクト>/locations/<リージョン>/queues/drive-qr-sign,TASKS_INVOKER=$sa"
```

キューが呼び返すのは `PUBLIC_ORIGIN` + `/tasks/sign`。呼び返しに付く OIDC トークンを
アプリが確かめるので、`--allow-unauthenticated` のままでよい。

## 7.7 組織の別の画面から使う（任意）

組織の業務アプリなど、別のオリジンの画面に「署名待ちの一覧」と「署名」を組み込みたいときに使う。
署名そのもの（鍵・タイムスタンプ・書き戻し・記録メール）はこれまでどおりこのアプリが行い、
相手の画面は一覧を読んで、押す・差し戻すを頼むだけになる。

1. OAuth クライアント（手順3のもの）の「承認済みの JavaScript 生成元」に、相手の画面のオリジンを足す
2. `API_ORIGINS` にそのオリジンを入れる（複数なら空白かカンマ区切り）

```powershell
gcloud run services update drive-qr-sign --region <リージョン> --project <プロジェクト> `
  --update-env-vars "API_ORIGINS=https://desk.example.org"
```

相手の画面がすること:

- Google Identity Services（`google.accounts.id`）で、**このアプリのクライアント ID** の ID トークンを取る。
  署名者は自分の Google アカウントを選ぶ（相手の画面のログインと同じアカウントでなくてよい）
- `GET /api/inbox` に `Authorization: Bearer <ID トークン>` を付けて一覧を読む。行ごとに
  `links`（`document`・`detail`・`sign`・`decline`・`withdraw`・`revoke`）と `csrf` が載っている
- 押すときは `links.sign` へ POST（フォームに `csrf` と `seal_choice`、ヘッダーに `X-Requested-With: inbox`）。
  差し戻し（`reason` も）・取り下げ・取り消しも同じ形。書類の PDF は `links.document`、印影の絵は
  `/seal/preview.png?choice=<seal_choices のどれか>` を同じヘッダーで取る

⚠ID トークンは期限（約1時間）まで、持っている人なら誰でも使える。クッキーのログインと同じく、
相手の画面には信頼できるものだけを `API_ORIGINS` に入れる。`API_ORIGINS` が無ければ
Bearer は受け付けず、CORS も許さない（今までどおり、このアプリの画面からしか使えない）。

## 8. 認証の記録を残す（任意・強く勧める）

⚠**署名を捏造できるのはアプリの管理者**である（→ README「管理者は署名を捏造できる」）。その対抗になるのは
**Google が作る記録**で、管理者にも消せない——保持期間の変更も削除もできない。
ただし**保持は6か月**なので、書類より先に消える。

```powershell
python toolsrchive_auth_log.py --authorize        # 初回だけ。管理者アカウントで許可する
python toolsrchive_auth_log.py --folder <DriveフォルダID> --days 7 `
  --timestamp http://timestamp.digicert.com
```

Drive にファイルとして置くのが要点。Vault が扱えるのは Gmail や Drive の**中身**であって
監査ログではないので、こうして初めて Vault の保持ルールに乗る。Drive の監査ログを
定期的に落としている組織なら、その回に相乗りさせるのが早い。

- ⚠置き先は**アプリの管理者ではない人**が管理するフォルダにする
- ⚠`--timestamp` を付けると束そのものに時刻が付き、**後から辻褄を合わせて作った記録**を
  出せなくなる。一方、**本人が正当に認証した直後に別の書類へ署名する**形の捏造は防げない
  （Google 側の記録に文書との結びつきが無いため）

## 動かないときに見るところ

| 症状 | 原因 |
|---|---|
| ヘルスチェックが 404 | `/healthz` は Cloud Run のフロントエンドが横取りする。このアプリは `/status` |
| 起動直後にコンテナが落ちる | 静的ファイルが配布物に入っていない。`pyproject.toml` の `package-data` を見る |
| ログに何も出ない | uvicorn は自前のロガーしか設定しない。アプリ側は `basicConfig` が要る（`main.py` で実施済み） |
| KMS が「そのダイジェストは使えない」 | 鍵のアルゴリズムと署名のダイジェストの不一致。`load_kms_signer(digest_algorithm=...)` を鍵に合わせる |
| ログインで「Token used too early」 | 端末の時計のずれ。許容幅は実装済み（30秒） |
| 署名ページが 403「この URL は無効です」 | QR の鍵が食い違っている。Secret Manager の値に改行が混ざっていないか見る（→ 5章）。アプリ側は前後の空白を落として突き合わせるので、いま作る QR では起きない |
| デプロイは通るのに誰も署名ページを開けない | `allUsers` が付いていない。組織ポリシーの「ドメイン制限共有」を疑う（→ 5章） |
| 署名が 409「ほかの人の署名と重なりました」 | 同時に押された。押し直せばよい（先の署名は消えていない） |
| 記録メールが迷惑メールに入る | 送信ドメインに DMARC が無い。`_dmarc.<送信サブドメイン>` を置く（→ 7章） |
