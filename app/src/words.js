// Rows follow the order of the five language routes. Only the active column is shipped per page.
export const languages = ['zh-TW','en','ja','zh-CN','ko']
export const names = ['正體中文','English','日本語','简体中文','한국어']
// English lives at the site root; every other language uses a lowercase path prefix.
export const slugs = {'zh-TW':'zh-tw',en:'',ja:'ja','zh-CN':'zh-cn',ko:'ko'}
export const home = lang => slugs[lang] ? '/'+slugs[lang]+'/' : '/'
// Production origin, used only for canonical/hreflang/Open Graph URLs.
export const origin = 'https://seal.sumiapps.com'
const rows = `
short|繁中|EN|日本語|简中|한국어
hubBack|回到 sumiapps.com|Back to sumiapps.com|sumiapps.com に戻る|返回 sumiapps.com|sumiapps.com으로 돌아가기
allApps|全部服務|All apps|すべてのツール|全部服务|전체 서비스
nav|導覽|Menu|メニュー|导航|메뉴
light|切換為淺色|Use light theme|ライトモードに切り替え|切换为浅色|라이트 모드로 전환
dark|切換為深色|Use dark theme|ダークモードに切り替え|切换为深色|다크 모드로 전환
language|語言|Language|言語|语言|언어
how|使用說明|How to use|使い方|使用说明|사용 방법
faq|常見問題|FAQ|よくある質問|常见问题|자주 묻는 질문
privacy|隱私權|Privacy|プライバシー|隐私|개인정보 보호
contact|聯絡我們|Contact us|お問い合わせ|联系我们|문의하기
family|Sumi 系列工具|Sumi Tools|Sumi シリーズ|Sumi 系列工具|Sumi 도구 모음
local|本機處理・不上傳檔案|Processed on your device · No file uploads|端末内処理・SumiSeal の処理中はアップロードしません|本地处理・不上传文件|기기 내 처리 · 파일 업로드 없음
brand|免註冊|No sign-up|登録不要|无需注册|가입 불필요
crypto1|密碼模式：Argon2id 金鑰推導|Password mode: Argon2id key derivation|パスワードモード：Argon2id 鍵導出|密码模式：Argon2id 密钥派生|비밀번호 모드: Argon2id 키 유도
crypto2|公鑰模式：X-Wing（ML-KEM-768＋X25519）後量子混合金鑰封裝|Public-key mode: X-Wing (ML-KEM-768 + X25519) post-quantum hybrid key encapsulation|公開鍵モード：X-Wing 耐量子ハイブリッド KEM（ML-KEM-768＋X25519）|公钥模式：X-Wing（ML-KEM-768＋X25519）后量子混合密钥封装|공개 키 모드: X-Wing(ML-KEM-768 + X25519) 포스트 양자 하이브리드 키 캡슐화
crypto3|檔案內容：AES-256-GCM，64 KiB 分塊驗證|File content: AES-256-GCM in authenticated 64 KiB chunks|ファイル内容：AES-256-GCM、64 KiB チャンクで認証|文件内容：AES-256-GCM，按 64 KiB 分块验证|파일 내용: AES-256-GCM, 64 KiB 단위로 인증
title|在你的裝置上加密檔案。|Encrypt files on your device.|端末上でファイルを暗号化。|在本地加密文件。|내 기기에서 파일을 암호화하세요.
subtitle|將檔案或資料夾加密成 .senc，再分享或保存。SumiSeal 全程在本機瀏覽器處理，不上傳檔案，無須註冊。支援密碼與後量子公鑰。|Encrypt files or folders into a .senc file, then share or store it. SumiSeal processes everything in your browser on your device, does not upload files, and needs no sign-up. Supports passwords and post-quantum public keys.|ファイルやフォルダを .senc に暗号化して、共有または保存します。SumiSeal は常にこの端末のブラウザー内で処理し、ファイルをアップロードせず、アカウント登録も不要です。パスワードと耐量子公開鍵に対応しています。|将文件或文件夹加密成 .senc，再分享或保存。SumiSeal 全程在本地浏览器中处理，不上传文件，无需注册。支持密码和后量子公钥。|파일이나 폴더를 .senc로 암호화한 뒤 공유하거나 보관하세요. SumiSeal은 모든 과정을 내 기기의 브라우저에서 처리하며, 파일을 업로드하지 않고 가입도 필요 없습니다. 비밀번호와 양자 내성 공개 키를 지원합니다.
openTitle|在你的裝置上解密檔案。|Decrypt files on your device.|端末上でファイルを復号。|在本地解密文件。|내 기기에서 파일을 복호화하세요.
openSub|選擇 .senc 檔案，依提示輸入密碼或使用金鑰。完整驗證通過後，即可逐一下載原始檔案。|Choose a .senc file, then enter the password or use a key when prompted. After the full verification passes, you can download each original file.|.senc ファイルを選び、画面の指示に従ってパスワードを入力するか、鍵をご利用ください。完全な検証が完了しましたら、元のファイルを順にダウンロードしていただけます。|选择 .senc 文件，按提示输入密码或使用密钥。完整验证通过后，即可逐个下载原始文件。|.senc 파일을 선택하고 안내에 따라 비밀번호를 입력하거나 키를 사용하세요. 전체 검증을 통과하면 원본 파일을 하나씩 내려받을 수 있습니다.
mode|操作模式|Action|操作|操作模式|작업
encrypt|加密|Encrypt|暗号化|加密|암호화
decrypt|解密|Decrypt|復号|解密|복호화
method|加密方式|Protection method|暗号化方式|加密方式|암호화 방식
password|密碼|Password|パスワード|密码|비밀번호
pq|後量子公鑰|Post-quantum key|耐量子公開鍵|后量子公钥|양자 내성 공개 키
placeholder|輸入密碼或通行片語|Password or passphrase|パスワードまたはパスフレーズ|输入密码或口令短语|비밀번호 또는 암호문구 입력
show|顯示或隱藏密碼|Show or hide password|パスワードの表示切り替え|显示或隐藏密码|비밀번호 표시 전환
generate|產生 6 詞通行片語|Generate 6-word passphrase|6 単語のパスフレーズを生成|生成 6 词口令短语|6단어 암호문구 생성
strength|預估強度|Estimated strength|推定強度|预估强度|예상 강도
weak|預估密碼強度低於 40 bits。請改用更長的密碼，或產生通行片語。|Estimated password strength is below 40 bits. Use a longer password or generate a passphrase.|パスワード推定強度が 40 bits 未満です。パスワードを長くするか、パスフレーズを生成してください。|估算的密码强度低于 40 bits。请改用更长的密码，或生成通行短语。|예상 비밀번호 강도가 40 bits 미만입니다. 더 긴 비밀번호를 사용하거나 패스프레이즈를 생성하세요.
remember|請先記下完整密碼，下一步需重新輸入確認。|Write down the full password first. You’ll need to enter it again in the next step.|次の手順で再入力するため、パスワードを控えてください。|请先记下完整密码，下一步需要重新输入确认。|다음 단계에서 다시 입력해 확인해야 하므로, 비밀번호 전체를 먼저 기록해 두세요.
memory|記憶體用量|Memory usage|メモリー使用量|内存用量|메모리 사용량
standard|跨裝置|All devices|全端末|跨平台|모든 기기
desktop|僅限電腦|Computer only|パソコン専用|仅限电脑|컴퓨터 전용
recipient|收件者公鑰|Recipient’s public key|受信者の公開鍵|收件人公钥|받는 사람의 공개 키
keygen|產生金鑰對|Generate key pair|鍵ペアを生成|生成密钥对|키 쌍 생성
rescue|一併建立救援金鑰檔|Also create a recovery key file|復旧鍵ファイルを追加|同时创建恢复密钥文件|복구 키 파일도 함께 만들기
rescueNote|公鑰模式可另外建立救援金鑰檔；持有該檔案即可獨立解密對應的加密檔。|In public-key mode, you can also create a recovery key file. That file alone is enough to decrypt the matching encrypted file.|公開鍵モードでは復旧鍵ファイルも作成できます。復旧鍵ファイルを持っていれば、対応する暗号化ファイルを単独で復号できます。|公钥模式可另外创建恢复密钥文件；持有该文件即可单独解密对应的加密文件。|공개 키 모드에서는 복구 키 파일을 따로 만들 수 있습니다. 이 파일만 있으면 해당 암호화 파일을 단독으로 복호화할 수 있습니다.
keyNote|請透過另一個管道核對公鑰指紋。只分享公鑰，私鑰請由收件者保存在本機。|Check the public key fingerprint over another channel. Share only the public key; the recipient should keep the private key on their own device.|別の経路で指紋を照合してください。公開鍵だけを共有し、秘密鍵は受信者の端末に保管してください。|请通过另一渠道核对公钥指纹。只分享公钥，私钥请由收件人保存在本地。|다른 경로로 공개 키 지문을 확인하세요. 공개 키만 공유하고, 개인 키는 받는 사람이 자신의 기기에 보관하세요.
badKey|請確認公鑰完整、沒有多餘或遺漏的字元，再試一次。|Make sure the public key is complete, with no extra or missing characters, then try again.|公開鍵に不足や余分な文字がないか確認し、もう一度お試しください。|请确认公钥完整，没有多余或遗漏的字符，然后再试一次。|공개 키가 온전한지, 불필요하거나 빠진 문자가 없는지 확인한 뒤 다시 시도하세요.
start|加密檔案|Encrypt files|ファイルを暗号化|加密文件|파일 암호화
unlock|驗證並解密|Verify and decrypt|検証して復号|验证并解密|검증 및 복호화
drop|將檔案或資料夾拖放至此|Drop files or folders here|ファイルまたはフォルダをここにドロップ|将文件或文件夹拖放至此|파일이나 폴더를 여기에 끌어다 놓으세요
dropOne|將 .senc 檔案拖放至此|Drop a .senc file here|.senc ファイルをここにドロップ|将 .senc 文件拖放至此|.senc 파일을 여기에 놓으세요
choose|選擇檔案|Choose files|ファイルを選択|选择文件|파일 선택
folder|選擇資料夾|Choose folder|フォルダを選択|选择文件夹|폴더 선택
batch|支援所有檔案類型，可一次選取多個檔案|Any file type · Select one or more files|形式を問わず複数選択できます|支持所有文件类型，可多选|모든 형식 지원 · 여러 파일 선택 가능
sample|加密示意・檔名皆為虛構|Encryption demo · Fictional names|暗号化の例・架空のファイル名|加密示意・文件名均为虚构|암호화 예시 · 가상 파일명
files|已選檔案|Selected files|選択したファイル|已选文件|선택한 파일
remove|移除|Remove|削除|移除|제거
add|加入檔案|Add files|ファイルを追加|添加文件|파일 추가
reset|重新開始|Start over|最初に戻る|重新开始|처음부터
cancel|取消|Cancel|キャンセル|取消|취소
waiting|等待中|Waiting|待機中|等待中|대기 중
prepare|準備金鑰|Preparing key|鍵を準備中|准备密钥|키 준비 중
working|處理中|Processing|処理中|处理中|처리 중
writing|寫入中|Writing|書き込み中|写入中|저장 중
done|已完成|Complete|完了|已完成|완료
inspect|選檔後會自動辨識解密方式。|Choose a file to detect the required key.|ファイルを選ぶと復号方式を判別します。|选择文件后将自动识别解密方式。|파일을 선택하면 복호화 방식을 확인합니다.
secret|私鑰|Private key|秘密鍵|私钥|개인 키
recovery|救援金鑰檔|Recovery key file|復旧鍵ファイル|恢复密钥文件|복구 키 파일
or|或|or|または|或|또는
secretInput|貼上私鑰或選擇私鑰檔|Paste a private key or choose a private key file|秘密鍵を貼り付けるか、秘密鍵ファイルを選択|粘贴私钥或选择私钥文件|개인 키 붙여 넣기 또는 개인 키 파일 선택
saveKey|下載私鑰|Save private key|秘密鍵を保存|下载私钥|개인 키 저장
saveRescue|下載救援金鑰檔|Save recovery key|復旧鍵を保存|下载恢复密钥文件|복구 키 저장
savePublic|下載公鑰|Save public key|公開鍵を保存|下载公钥|공개 키 저장
keyCard|保管解密資料|Keep your key safe|復号情報を保管|保管解密凭据|복호화 정보 보관
cipherCard|加密檔案|Encrypted file|暗号化ファイル|加密文件|암호화된 파일
saveCipher|下載加密檔|Download encrypted file|暗号化ファイルを保存|下载加密文件|암호화된 파일 저장
savePlain|下載原始檔|Download original|元のファイルを保存|下载原始文件|원본 다운로드
separate|請將密碼或金鑰與加密檔分開保存；SumiSeal 無法代為找回遺失的密碼或金鑰。|Store the password or key separately from the encrypted file. SumiSeal cannot recover a lost password or key for you.|パスワードや鍵は、暗号化ファイルとは別に保管してください。SumiSealは、紛失したパスワードや鍵を代わりに思い出すことはできません。|请将密码或密钥与加密文件分开保管；SumiSeal 无法帮你找回丢失的密码或密钥。|비밀번호나 키는 암호화된 파일과 따로 보관하세요. 비밀번호나 키를 잃어버리면 SumiSeal이 대신 찾아 드릴 수 없습니다.
confirmPw|重新輸入完整密碼或通行片語|Re-enter the full password or passphrase|パスワードまたはフレーズをもう一度入力してください|重新输入完整密码或通行短语|비밀번호 또는 패스프레이즈 전체를 다시 입력
finger|公鑰指紋|Public key fingerprint|公開鍵の指紋|公钥指纹|공개 키 지문
confirmFp|核對公鑰指紋，並輸入最後 4 碼|Check the public key fingerprint and enter its last 4 characters|公開鍵の指紋を確認し、末尾 4 文字を入力してください|核对公钥指纹，并输入最后 4 位|공개 키 지문을 확인하고 마지막 4자리 입력
verify|驗證|Verify|検証|验证|검증
reimport|請重新選擇剛儲存的金鑰檔，測試能否解密。|Choose the key file you just saved again to test that it can decrypt.|保存した鍵ファイルを選び直して検証|请重新选择刚保存的密钥文件，测试能否解密。|방금 저장한 키 파일을 다시 선택해 복호화할 수 있는지 확인하세요.
verified|驗證通過|Verified|検証済み|验证通过|검증 완료
channels|請使用解密頁或離線解密器，開啟 .senc 加密檔。|Open the .senc encrypted file with the Decrypt page or the offline decryptor.|復号ページまたはオフライン復号器で .senc を開いてください。|请使用解密页或离线解密器打开 .senc 加密文件。|복호화 페이지나 오프라인 복호화 도구에서 .senc 암호화 파일을 여세요.
offline|下載離線解密器|Download offline decryptor|オフライン復号ツールを保存|下载离线解密工具|오프라인 복호화 도구 다운로드
warning|請勿使用隨加密檔寄來的解密器。請另行從可信來源取得離線解密器，驗證簽章後再斷網開啟。|Do not use a decryptor that was sent along with the encrypted file. Get the offline decryptor separately from a trusted source, verify its signature, then open it with your network disconnected.|暗号化されたファイルと一緒に送られてきた復号ツールは使用しないでください。信頼できる別の経路で復号ツールを入手し、署名を検証したうえで端末をネットワークから切断して実行してください。|请勿使用随加密文件发来的解密器。请另行从可信来源获取离线解密器，验证签名后再断网打开。|암호화 파일과 함께 받은 복호화 도구는 사용하지 마세요. 신뢰할 수 있는 출처에서 오프라인 복호화 도구를 따로 받아 서명을 검증한 뒤, 네트워크 연결을 끊고 여세요.
verifyTitle|驗證離線解密器|Verify the offline decryptor|オフライン復号ツールの検証|验证离线解密工具|오프라인 복호화 도구 검증
verifyIntro|下載後請核對 SHA-256，並使用 minisign 驗證簽章。驗證用的公鑰必須來自可信來源。簽章驗證通過，表示檔案由對應私鑰的持有者簽署，且簽署後未遭修改；這不代表解密器本身沒有漏洞或安全風險。|After downloading, check the SHA-256 and verify the signature with minisign. The public key used for verification must come from a trusted source. A valid signature means the file was signed by the holder of the matching private key and has not been modified since it was signed; it does not mean the decryptor itself has no vulnerabilities or security risks.|ダウンロード後は SHA-256 を照合し、minisign で署名を検証してください。署名が示すのは、当該ファイルがこの公開鍵に対応する秘密鍵の保持者によって署名されており、署名後に改変されていないことです。この判断の前提は、公開鍵が信頼できる出所から得られたものであることです。署名にはそれ以外の意味はありません。|下载后请核对 SHA-256，并使用 minisign 验证签名。用于验证的公钥必须来自可信来源。签名验证通过，表示文件由对应私钥的持有者签署，且签署后未被修改；这不代表解密器本身没有漏洞或安全风险。|다운로드한 뒤 SHA-256을 확인하고 minisign으로 서명을 검증하세요. 검증에 쓰는 공개 키는 신뢰할 수 있는 출처에서 받아야 합니다. 서명 검증을 통과했다는 것은 이 파일을 대응하는 개인 키의 보유자가 서명했고 서명 이후 변경되지 않았다는 뜻입니다. 복호화 도구 자체에 취약점이나 보안 위험이 없다는 뜻은 아닙니다.
verifyPub|minisign 公鑰|minisign public key|minisign 公開鍵|minisign 公钥|minisign 공개 키
verifyPubFile|公鑰檔|Public key file|公開鍵ファイル|公钥文件|공개 키 파일
verifySigFile|簽章檔|Signature file|署名ファイル|签名文件|서명 파일
verifyTestKey|測試金鑰：僅供測試，不是正式金鑰。|TEST key: for testing only, not the production key.|テスト鍵：テスト専用であり、正式な鍵ではありません。|测试密钥：仅供测试，不是正式密钥。|테스트 키: 테스트 빌드 전용이며 정식 키가 아닙니다.
verifyInstall|安裝 minisign|Install minisign|minisignのインストール|安装 minisign|minisign 설치
verifyMac|macOS：brew install minisign（若已安裝，請執行 brew upgrade minisign）|macOS: brew install minisign (if it is already installed, run brew upgrade minisign)|macOS：brew install minisign（インストール済みの場合は brew upgrade minisign）|macOS：brew install minisign（如已安装，请运行 brew upgrade minisign）|macOS: brew install minisign (이미 설치했다면 brew upgrade minisign을 실행하세요)
verifyWin|Windows：winget install jedisct1.minisign|Windows: winget install jedisct1.minisign|Windows：winget install jedisct1.minisign|Windows：winget install jedisct1.minisign|Windows: winget install jedisct1.minisign
verifyLinux|Linux：請從 GitHub 上 jedisct1/minisign 的 Releases 頁面下載 minisign 2.0 或更新版本。若 Debian／Ubuntu 套件庫提供的版本較舊，便無法驗證此簽章。|Linux: download minisign 2.0 or later from the Releases page of jedisct1/minisign on GitHub. If the version in the Debian/Ubuntu package repositories is older, it cannot verify this signature.|Linux：GitHub 上の jedisct1/minisign の Releases ページから minisign 2.0 以降をダウンロードしてください。Debian／Ubuntu のパッケージリポジトリに含まれるバージョンが古い場合は、この署名を検証できません。|Linux：请从 GitHub 上 jedisct1/minisign 的 Releases 页面下载 minisign 2.0 或更新版本。Debian／Ubuntu 软件源提供的版本如果较旧，将无法验证此签名。|Linux: GitHub의 jedisct1/minisign Releases 페이지에서 minisign 2.0 이상을 내려받으세요. Debian/Ubuntu 패키지 저장소에서 제공하는 버전이 낮으면 이 서명을 검증할 수 없습니다.
verifyVersion|此簽章採用 minisign 2.0 的 SLH-DSA（FIPS 205）演算法，請使用 minisign 2.0 或更新版本驗證。0.12 等舊版無法驗證此簽章，會顯示「Unsupported signature algorithm」。請用以下指令確認版本：|This signature uses the SLH-DSA (FIPS 205) algorithm in minisign 2.0. Verify it with minisign 2.0 or later. Older versions such as 0.12 cannot verify this signature and show “Unsupported signature algorithm”. Check your version with the following command:|この署名には minisign 2.0 で採用されている SLH-DSA（FIPS 205）アルゴリズムが使用されているため、minisign 2.0 以降が必要です。0.12 などの旧版では検証できず、「Unsupported signature algorithm」と表示されます。バージョンの確認は以下のコマンドで行えます。|此签名采用 minisign 2.0 的 SLH-DSA（FIPS 205）算法，请使用 minisign 2.0 或更新版本验证。0.12 等旧版本无法验证此签名，会显示“Unsupported signature algorithm”。请用以下命令确认版本：|이 서명은 minisign 2.0의 SLH-DSA(FIPS 205) 알고리즘을 사용하므로 minisign 2.0 이상으로 검증하세요. 0.12 등 이전 버전은 이 서명을 검증할 수 없으며 "Unsupported signature algorithm"이 표시됩니다. 다음 명령으로 버전을 확인하세요.
verifySteps|驗證簽章（可離線進行）：將 sumi-decryptor-v1.html、sumi-decryptor-v1.html.minisig2 與 minisign.pub 放在同一個資料夾，再執行以下指令：|Verify the signature (works offline): put sumi-decryptor-v1.html, sumi-decryptor-v1.html.minisig2 and minisign.pub in the same folder, then run the following command:|検証方法（オフラインでも可）：sumi-decryptor-v1.html、sumi-decryptor-v1.html.minisig2、minisign.pub を同一フォルダに配置し、以下を実行します。|验证签名（可离线进行）：将 sumi-decryptor-v1.html、sumi-decryptor-v1.html.minisig2 与 minisign.pub 放在同一个文件夹，然后运行以下命令：|서명 검증(오프라인에서도 가능): sumi-decryptor-v1.html, sumi-decryptor-v1.html.minisig2, minisign.pub을 같은 폴더에 두고 다음 명령을 실행하세요.
verifySha|核對 SHA-256：macOS 使用 shasum -a 256 sumi-decryptor-v1.html；Linux 使用 sha256sum sumi-decryptor-v1.html（或 shasum -a 256 sumi-decryptor-v1.html）；Windows 使用 certutil -hashfile sumi-decryptor-v1.html SHA256。請確認結果與上方顯示的值相同。|Check the SHA-256: on macOS, use shasum -a 256 sumi-decryptor-v1.html; on Linux, use sha256sum sumi-decryptor-v1.html (or shasum -a 256 sumi-decryptor-v1.html); on Windows, use certutil -hashfile sumi-decryptor-v1.html SHA256. Make sure the result matches the value shown above.|SHA-256 を照合してください。macOS：shasum -a 256 sumi-decryptor-v1.html；Linux：sha256sum sumi-decryptor-v1.html（または shasum -a 256 sumi-decryptor-v1.html）；Windows：certutil -hashfile sumi-decryptor-v1.html SHA256。結果は、上に表示された値と同一であることを確認してください。|核对 SHA-256：macOS 使用 shasum -a 256 sumi-decryptor-v1.html；Linux 使用 sha256sum sumi-decryptor-v1.html（或 shasum -a 256 sumi-decryptor-v1.html）；Windows 使用 certutil -hashfile sumi-decryptor-v1.html SHA256。请确认结果与上方显示的值相同。|SHA-256 확인: macOS에서는 shasum -a 256 sumi-decryptor-v1.html, Linux에서는 sha256sum sumi-decryptor-v1.html(또는 shasum -a 256 sumi-decryptor-v1.html), Windows에서는 certutil -hashfile sumi-decryptor-v1.html SHA256을 사용하세요. 결과가 위에 표시된 값과 같은지 확인하세요.
invalid|密碼或金鑰不符，或檔案已損毀。|The password or key is incorrect, or the file is damaged.|パスワードや鍵が違うか、ファイルが破損しています。|密码或密钥不匹配，或文件已损坏。|비밀번호나 키가 다르거나 파일이 손상되었습니다.
failed|無法完成作業。請檢查檔名是否有效、是否有重複檔案，並確認可用空間足夠後再試一次。|The task could not be completed. Check that file names are valid, that there are no duplicate files, and that there is enough available space, then try again.|処理に失敗しました。ファイル名が有効かどうか、重複したファイルがないか、十分な空き容量があるかを確認し、もう一度お試しください。|无法完成操作。请检查文件名是否有效、是否有重复文件，并确认可用空间充足后再试一次。|작업을 완료하지 못했습니다. 파일 이름이 유효한지, 중복된 파일이 없는지, 여유 공간이 충분한지 확인한 뒤 다시 시도하세요.
blocked|請先移除疑似金鑰或密碼的檔案，再重新選檔。|Remove possible key or password files and select again.|鍵やパスワードの可能性があるファイルを除いて選び直してください。|请移除疑似密钥或密码文件后重新选择。|키 또는 비밀번호로 보이는 파일을 빼고 다시 선택하세요.
limit|所選檔案的總大小超過單次上限，請分批加密。|The total size of the selected files exceeds the per-run limit. Please encrypt in smaller batches.|選択したファイルの合計サイズが1回あたりの上限を超えています。複数回に分けて暗号化してください。|所选文件的总大小超过单次上限，请分批加密。|선택한 파일의 총 크기가 1회 상한을 초과했습니다. 나누어 암호화해 주세요.
limitMany|所選檔案共 {size}，超過單次上限 {limit}。請分批加密。|The selected files total {size}, which exceeds the per-run limit of {limit}. Please encrypt in smaller batches.|選択したファイルは合計 {size} であり、1回あたりの上限 {limit} を超えています。複数回に分けて暗号化してください。|所选文件共 {size}，超过单次上限 {limit}。请分批加密。|선택한 파일은 총 {size}로, 1회 상한 {limit}를 초과합니다. 나누어 암호화해 주세요.
limitManyMobile|所選檔案共 {size}，超過單次上限 {limit}。請分批加密或改用電腦。|The selected files total {size}, which exceeds the per-run limit of {limit}. Please encrypt in smaller batches or use a computer.|選択したファイルは合計 {size} であり、1回あたりの上限 {limit} を超えています。分割して暗号化するか、パソコンでお試しください。|所选文件共 {size}，超过单次上限 {limit}。请分批加密，或改用电脑。|선택한 파일은 총 {size}로, 1회 상한 {limit}를 초과합니다. 나누어 암호화하거나 컴퓨터를 사용해 주세요.
limitOne|此檔案大小為 {size}，超過單次上限 {limit}。請改用較小的檔案。|This file is {size}, which exceeds the per-run limit of {limit}. Please use a smaller file.|このファイルは {size} あり、1回あたりの上限 {limit} を超えています。より小さいファイルに変更してください。|此文件大小为 {size}，超过单次上限 {limit}。请改用较小的文件。|이 파일은 {size}로, 1회 상한 {limit}를 초과합니다. 더 작은 파일을 사용해 주세요.
limitOneMobile|此檔案大小為 {size}，超過單次上限 {limit}。請改用較小的檔案，或改用電腦處理。|This file is {size}, which exceeds the per-run limit of {limit}. Please use a smaller file, or use a computer instead.|このファイルは {size} あり、1回あたりの上限 {limit} を超えています。より小さいファイルに変更するか、パソコンでお試しください。|此文件大小为 {size}，超过单次上限 {limit}。请改用较小的文件，或改用电脑处理。|이 파일은 {size}로, 1회 상한 {limit}를 초과합니다. 더 작은 파일을 사용하거나 컴퓨터에서 처리해 주세요.
limitBigInside|所選檔案共 {size}，超過單次上限 {limit}，其中有個別檔案超過上限。請先移除超過上限的檔案，或改用較小的檔案。|The selected files total {size}, which exceeds the per-run limit of {limit}, and some individual files exceed the limit. Please remove the files that exceed the limit first, or use smaller files.|選択したファイルは合計 {size} であり、1回あたりの上限 {limit} を超えています。また、上限を超えたファイルも含まれています。該当のファイルを取り除くか、より小さいファイルに置き換えてください。|所选文件共 {size}，超过单次上限 {limit}，其中有单个文件超过上限。请先移除超过上限的文件，或改用较小的文件。|선택한 파일은 총 {size}로 1회 상한 {limit}를 초과하며, 그중 일부 파일은 단독으로도 상한을 초과합니다. 상한을 초과하는 파일을 먼저 제외하거나 더 작은 파일을 사용해 주세요.
limitCount|已選 {count} 個檔案，超過單次上限 {limit} 個檔案。請減少檔案數量後再試一次。|{count} files selected, which exceeds the per-run limit of {limit} files. Please select fewer files and try again.|{count} 個のファイルを選択しましたが、1回あたりの上限は {limit} 個です。ファイル数を減らしてから、もう一度お試しください。|已选 {count} 个文件，超过单次上限 {limit} 个文件。请减少文件数量后再试一次。|파일 {count}개를 선택해 1회 상한인 {limit}개를 초과했습니다. 파일 수를 줄인 뒤 다시 시도해 주세요.
limitPackedMany|所選檔案共 {size}，加上封裝所需的額外資料後，超過單次上限 {limit}。請分批加密。|The selected files total {size}. With the extra data needed for packaging, this exceeds the per-run limit of {limit}. Please encrypt in smaller batches.|選択したファイルは合計 {size} であり、パッケージ化に必要な追加データを含めると1回あたりの上限 {limit} を超えます。複数回に分けて暗号化してください。|所选文件共 {size}，加上封装所需的额外数据后，超过单次上限 {limit}。请分批加密。|선택한 파일은 총 {size}이며, 묶는 데 필요한 추가 데이터를 더하면 1회 상한 {limit}를 초과합니다. 나누어 암호화해 주세요.
limitPackedManyMobile|所選檔案共 {size}，加上封裝所需的額外資料後，超過單次上限 {limit}。請分批加密或改用電腦。|The selected files total {size}. With the extra data needed for packaging, this exceeds the per-run limit of {limit}. Please encrypt in smaller batches or use a computer.|選択したファイルは合計 {size} であり、パッケージ化に必要な追加データを含めると1回あたりの上限 {limit} を超えます。分割して暗号化するか、パソコンでお試しください。|所选文件共 {size}，加上封装所需的额外数据后，超过单次上限 {limit}。请分批加密，或改用电脑。|선택한 파일은 총 {size}이며, 묶는 데 필요한 추가 데이터를 더하면 1회 상한 {limit}를 초과합니다. 나누어 암호화하거나 컴퓨터를 사용해 주세요.
limitOneDecrypt|此檔案大小為 {size}，超過單次上限 {limit}。請寄件者將原始檔案分批加密後再提供。|This file is {size}, which exceeds the per-run limit of {limit}. Please ask the sender to encrypt the original files in smaller batches and send them again.|このファイルは {size} であり、1回あたりの上限 {limit} を超えています。送信者に分割して暗号化して再提供していただくようお願いしてください。|此文件大小为 {size}，超过单次上限 {limit}。请发件人将原始文件分批加密后再提供。|이 파일은 {size}로, 1회 상한 {limit}를 초과합니다. 보낸 사람에게 원본 파일을 나누어 암호화해서 다시 보내 달라고 요청해 주세요.
limitOneDecryptMobile|此檔案大小為 {size}，超過單次上限 {limit}。請寄件者將原始檔案分批加密後再提供，或改用電腦解密。|This file is {size}, which exceeds the per-run limit of {limit}. Please ask the sender to encrypt the original files in smaller batches and send them again, or decrypt it on a computer.|このファイルは {size} であり、1回あたりの上限 {limit} を超えています。送信者遵循に分割して暗号化して再提供していただくか、パソコンでお試しください。|此文件大小为 {size}，超过单次上限 {limit}。请发件人将原始文件分批加密后再提供，或改用电脑解密。|이 파일은 {size}로, 1회 상한 {limit}를 초과합니다. 보낸 사람에게 원본 파일을 나누어 암호화해서 다시 보내 달라고 요청하거나, 컴퓨터에서 복호화해 주세요.
guideDecrypt|選擇一個 .senc 檔案，再依提示輸入密碼、貼上私鑰（或選擇私鑰檔），或選擇救援金鑰檔。按「驗證並解密」後，全程在本機處理。|Choose one .senc file, then, as prompted, enter the password, paste the private key (or choose the private key file), or choose the recovery key file. After you select “Verify and decrypt”, everything is processed on your device.|.senc ファイルを選択し、表示される指示に従ってパスワードを入力するか、秘密鍵を貼り付けるか、秘密鍵ファイルまたは復旧鍵ファイルを選択してください。「検証して復号」を押すと、端末上で今すぐ処理します。|选择一个 .senc 文件，然后按提示输入密码、粘贴私钥（或选择私钥文件），或选择恢复密钥文件。点击“验证并解密”后，全程在本地处理。|.senc 파일 하나를 선택한 뒤 안내에 따라 비밀번호를 입력하거나, 개인 키를 붙여 넣거나(또는 개인 키 파일을 선택하거나), 복구 키 파일을 선택하세요. "검증 및 복호화"를 누르면 모든 과정이 기기에서 처리됩니다.
cap|容量上限|Size limit|容量上限|容量上限|용량 한도
stream|串流儲存|Streaming save|ストリーム保存|流式保存|스트리밍 저장
large|處理大型檔案時，會先提示你選擇儲存位置，再以串流方式寫入。|For large files, you will first be asked to choose where to save, and the data is then written as a stream.|大きなファイルを処理する場合、保存先を選択してからストリーミングで書き込みます。|处理大文件时，会先提示你选择保存位置，再以流式方式写入。|대용량 파일을 처리할 때는 먼저 저장 위치를 선택하라는 안내가 표시되며, 이후 스트리밍 방식으로 기록됩니다.
mobileKdf|解密此檔案所需的記憶體超過手機版上限，請改用電腦解密。|Decrypting this file needs more memory than the limit for phones allows. Please decrypt it on a computer.|このファイルを復号するには、モバイル端末の上限を超えるメモリーが必要です。パソコンで復号してください。|解密此文件所需的内存超过手机版上限，请改用电脑解密。|이 파일을 복호화하는 데 필요한 메모리가 휴대폰의 상한을 초과합니다. 컴퓨터에서 복호화해 주세요.
crash|上次作業中斷，可能是記憶體不足。請關閉其他分頁或程式後再試一次。|The last task was interrupted, possibly due to insufficient memory. Close other tabs or apps and try again.|前回の処理が中断されました。メモリー不足の可能性があります。他のタブやプログラムを終了してから、もう一度お試しください。|上次操作中断，可能是内存不足。请关闭其他标签页或程序后再试一次。|이전 작업이 중단되었습니다. 메모리가 부족했을 수 있습니다. 다른 탭이나 프로그램을 닫은 뒤 다시 시도해 주세요.
lost|離開後將無法繼續目前作業，尚未儲存的金鑰也會遺失。確定要離開？|If you leave, you can’t continue the current task, and any unsaved keys will be lost. Leave anyway?|タブを離れると、進行状況と未保存の鍵は失われます。移動しますか？|离开后将无法继续当前操作，未保存的密钥也会丢失。确定要离开吗？|나가면 현재 작업을 이어갈 수 없으며, 저장하지 않은 키도 사라집니다. 나갈까요?
leave|離開|Leave|移動|离开|나가기
guide|選擇或拖放檔案、資料夾，設定密碼或貼上收件者的公鑰後，再按「加密檔案」。多個檔案會連同相對路徑封裝成一個 .senc。|Choose or drop files or folders, set a password or paste the recipient’s public key, then select “Encrypt files”. Multiple files are packed into one .senc file together with their relative paths.|ファイルやフォルダを選択、またはドロップし、パスワードを設定するか受信者の公開鍵を貼り付けてから「ファイルを暗号化」を押してください。複数のファイルは相対パスとともに 1 つの .senc にパッケージ化されます。|选择或拖放文件、文件夹，设置密码或粘贴收件人的公钥，然后点击“加密文件”。多个文件会连同相对路径封装成一个 .senc。|파일이나 폴더를 선택하거나 끌어다 놓고, 비밀번호를 설정하거나 받는 사람의 공개 키를 붙여 넣은 뒤 "파일 암호화"를 누르세요. 여러 파일은 상대 경로와 함께 하나의 .senc로 묶입니다.
question|可以找回密碼或私鑰嗎？|Can I recover a password or private key?|パスワードや秘密鍵を復元できますか？|能找回密码或私钥吗？|비밀번호나 개인 키를 복구할 수 있나요?
question2|成功解密代表寄件者可信嗎？|Does successful decryption mean the sender can be trusted?|復号に成功した場合、送信者を信頼できますか？|解密成功代表发件人可信吗？|복호화에 성공하면 보낸 사람을 믿을 수 있나요?
trust|成功解密表示使用了正確的密碼或金鑰，但無法確認寄件者身分，也不代表寄件者可信。請透過另一個管道核對寄件者身分；使用公鑰模式時，也請核對公鑰指紋。請勿開啟來路不明的檔案。|Successful decryption means the correct password or key was used. It does not confirm the sender’s identity, and it does not mean the sender is trustworthy. Verify the sender’s identity over another channel; in public-key mode, also check the public key fingerprint. Do not open files of unknown origin.|復号に成功したことは、正しいパスワードまたは鍵が使われたことを示すだけです。送信者を特定したり、送信者が信頼できることを証明したりするものではありません。公開鍵の指紋と送信者の身元は別途確認し、出所不明のファイルは開かないでください。|解密成功表示使用了正确的密码或密钥，但不能确认发件人身份，也不代表发件人可信。请通过另一渠道核对发件人身份；使用公钥模式时，也请核对公钥指纹。请勿打开来路不明的文件。|복호화에 성공했다는 것은 올바른 비밀번호나 키를 사용했다는 뜻일 뿐, 보낸 사람의 신원을 확인해 주지 않으며 보낸 사람을 믿을 수 있다는 뜻도 아닙니다. 보낸 사람의 신원은 다른 경로로 확인하고, 공개 키 모드를 사용할 때는 공개 키 지문도 확인하세요. 출처를 알 수 없는 파일은 열지 마세요.
data|檔案與金鑰僅在本機處理。本站沒有分析或追蹤程式，只在瀏覽器記住主題設定與上次作業是否中斷的標記。|Files and keys are processed only on your device. This site has no analytics or tracking; the browser stores only your theme setting and a flag noting whether the last task was interrupted.|ファイルと鍵は端末内で処理します。解析や追跡は行いません。ブラウザーにはテーマと、前回の処理が中断されたかどうかの目印だけを保存します。|文件与密钥仅在本地处理。本站没有分析或跟踪程序，只在浏览器中记住主题设置，以及上次操作是否中断的标记。|파일과 키는 기기에서만 처리됩니다. 이 사이트에는 분석이나 추적 프로그램이 없으며, 브라우저에는 테마 설정과 이전 작업이 중단되었는지를 나타내는 표시만 저장합니다.
residue|瀏覽器擴充功能可能讀取頁面內容。SumiSeal 無法保證清除記憶體、暫存磁碟或剪貼簿中的殘留資料。|Browser extensions may read page contents. SumiSeal cannot guarantee that leftover data is cleared from memory, temporary disk storage or the clipboard.|ブラウザー拡張機能がページの内容を読み取る可能性があります。SumiSeal は、メモリ、一時ディスク、およびクリップボードに残るデータを確実に消去することを保証しません。|浏览器扩展可能读取页面内容。SumiSeal 无法保证清除内存、磁盘缓存或剪贴板中的残留数据。|브라우저 확장 프로그램이 페이지 내용을 읽을 수 있습니다. SumiSeal은 메모리, 임시 디스크 저장 공간, 클립보드에 남은 데이터가 지워진다고 보장할 수 없습니다.
audit|尚未經過獨立審計|Not independently audited|独立監査未実施|尚未经过独立审计|아직 독립 감사를 받지 않음
missing|找不到這個頁面|Page not found|ページが見つかりません|找不到页面|페이지를 찾을 수 없습니다
back|回到首頁|Back to home|ホームに戻る|返回首页|홈으로 돌아가기
copyPw|複製|Copy|コピー|复制|복사
copyPwLabel|複製密碼|Copy password|パスワードをコピー|复制密码|비밀번호 복사
copied|已複製|Copied|コピーしました|已复制|복사됨
copyFail|複製失敗，請手動選取密碼後再複製。|Couldn’t copy. Select the password manually, then copy it.|コピーできませんでした。パスワードを手動で選択してからコピーしてください。|复制失败，请手动选取密码后再复制。|복사하지 못했습니다. 비밀번호를 직접 선택해 복사해 주세요.
copyNote|剪貼簿內容可能被其他應用程式讀取，或同步到其他裝置。使用後請自行清除剪貼簿。|The clipboard may be read by other apps or synced to other devices. Clear the clipboard yourself after use.|クリップボードは他のアプリケーションから参照されたり、他の端末と同期される可能性があります。使用後は必ずクリップボードを消去してください。|剪贴板内容可能被其他应用读取，或同步到其他设备。用完请自行清除剪贴板。|클립보드 내용은 다른 앱이 읽거나 다른 기기로 동기화될 수 있습니다. 사용이 끝나면 클립보드를 직접 지워 주세요.
techNav|技術說明|Technology|技術解説|技术说明|기술 설명
techLink|想了解加密方式、.senc 檔案格式與已知限制，請看技術說明。|For the encryption methods, the .senc file format and known limitations, see the Technology page.|暗号化方式、.senc フォーマット、および既知の制限については、技術解説をご覧ください。|想了解加密方式、.senc 文件格式与已知限制，请查看技术说明。|암호화 방식, .senc 파일 형식, 알려진 제한 사항은 기술 설명에서 확인하세요.
`.trim().split('\n').map(line=>line.split('|'))
export function words(lang) {
  const index=languages.indexOf(lang)+1
  return Object.fromEntries(rows.map(row=>{
    if (row.length!==6 || !row[index]) throw Error(row[0])
    return [row[0],row[index]]
  }))
}
