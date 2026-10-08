"""署名済み PDF の署名を、記録メールと突き合わせる。

    python tools/verify_receipts.py <署名済み.pdf>

署名ごとに「押した人」と「その署名を押した直後の PDF の SHA-256」を出す。
アプリを通った署名なら、押した人の受信箱に同じハッシュを書いた記録メール
（件名 `[署名の記録] <ファイル ID>`）が届いている。

- ハッシュの一致するメールがある → アプリを通って押された署名
- メールが無い・ハッシュが違う → アプリの外で作られた署名（管理者が KMS を直に使った等）

メールの確かめ方は、ハッシュでメールを検索するだけ（Gmail なら検索欄にハッシュを貼る）。
メールそのものが本物かは、受信側が付けた受信日時と、差出人ドメインの DKIM で確かめる。
"""

from __future__ import annotations

import sys
from pathlib import Path

from drive_qr_sign.signing import signature_receipts


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__)
        return 2
    pdf = Path(argv[0]).read_bytes()
    receipts = signature_receipts(pdf)
    if not receipts:
        print("署名がありません")
        return 0
    for number, (field, signer, digest) in enumerate(receipts, start=1):
        print(f"{number}. {field}  {signer}")
        print(f"   {digest}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
