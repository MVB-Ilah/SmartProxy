# SmartProxy: tự chuyển hướng trang bị chặn qua Tailscale

```
Trình duyệt → SmartProxy (127.0.0.1:8899) ─┬─ đi thẳng nếu được
                                            └─ bị chặn → SOCKS5 trên máy ở xa (qua Tailscale)
```

## Dùng

Copy **`dist\SmartProxy.exe`** (khoảng 50 KB) vào một thư mục riêng trên **cả hai máy**, rồi nhấp đúp. Không cần cài gì thêm: app chạy trên .NET Framework 4.8 (giao diện WPF), có sẵn trong Windows 10/11.

**Máy ở xa** (mạng không bị chặn):
1. Chọn "Máy ở xa (SOCKS server)".
2. Nhập IP Tailscale của chính máy đó kèm cổng, ví dụ `100.101.102.103:1080`. Xem IP bằng `tailscale ip -4`.
3. Bấm **Bật**.
4. Khi máy bị chặn kết nối tới lần đầu, nó hiện trong "Thiết bị được dùng máy này". Xem đúng tên và IP rồi bấm **Cho phép**. Chỉ cần làm một lần cho mỗi máy.

**Máy bị chặn**:
1. Chọn "Máy bị chặn".
2. Nhập địa chỉ ở trên. Nếu để trống, app tự tìm trong tailnet và điền sẵn. Khi bật, app hỏi lại trước khi dùng máy tự tìm thấy: chỉ đồng ý nếu đó là máy bạn tin.
3. Bấm **Bật**.

Khi bật, app tự đặt proxy cho Windows. Khi bấm Tắt, hoặc chọn Thoát ở icon khay hệ thống, app trả lại cài đặt proxy như cũ.

**Giao diện sáng / tối:** mặc định app theo cài đặt sáng/tối của Windows. Bấm nút mặt trời/mặt trăng ở góc trên để đổi. App ghi nhớ lựa chọn vào `config.ini`.

**Khay hệ thống:** bấm nút thu nhỏ (–) hoặc nút đóng (×) thì cửa sổ ẩn xuống khay hệ thống, proxy vẫn chạy bình thường. Icon có chấm xanh nghĩa là đang chạy. Bấm vào icon để mở lại cửa sổ; chuột phải để Bật/Tắt hoặc Thoát. Windows 11 có thể giấu icon trong mũi tên ^ ở khay: kéo icon ra thanh tác vụ nếu muốn luôn thấy. Mở lại file exe khi app đang ẩn sẽ hiện lại cửa sổ cũ, không mở thêm bản thứ hai. Muốn thoát hẳn app: chuột phải icon ở khay → **Thoát**. Khi Windows đăng xuất hoặc tắt máy, app cũng tự thoát và trả lại proxy như cũ.

**Tự chạy khi khởi động máy:** bật công tắc "Tự chạy khi khởi động Windows" trong app. Mỗi lần đăng nhập Windows, app tự bật proxy và chỉ nằm ở khay hệ thống, không hiện cửa sổ. App ghi vào `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, nên không cần quyền admin. Nếu bạn chuyển exe sang chỗ khác, công tắc sẽ hiện tắt: bật lại là app cập nhật đường dẫn mới. Nếu bạn tắt SmartProxy trong Task Manager (tab Khởi động), công tắc trong app cũng hiện tắt. App đọc lại trạng thái này mỗi khi cửa sổ được mở lên. Bật công tắc trong app sẽ gỡ trạng thái tắt trong Task Manager. Nếu trước đây bạn đã tạo shortcut trong `shell:startup`, hãy xóa shortcut đó đi. Dòng lệnh tương ứng là `SmartProxy.exe --start --tray`.

App chỉ cho phép SOCKS server lắng nghe trên IP Tailscale của chính máy đó (lấy từ card mạng Tailscale). Nhờ vậy người ngoài internet không dùng ké được. SOCKS không có mật khẩu, nhưng chỉ thiết bị bạn đã bấm "Cho phép" mới dùng được (Tailscale bảo đảm IP trong tailnet là thật). Bấm × để thôi cho phép; kết nối đang mở chạy nốt rồi mới dừng. Vẫn nên dùng Access controls của Tailscale để chỉ cho máy của bạn vào cổng 1080. Máy ở xa nhận tối đa 512 kết nối cùng lúc và đóng kết nối không có dữ liệu trong 30 phút.

## Các file app tạo cạnh SmartProxy.exe

App lưu các file này ngay cạnh file exe, nên bạn có thể mang cả thư mục sang máy khác. Nếu thư mục chứa exe không ghi được (ví dụ `C:\Program Files`), app lưu vào `%APPDATA%\SmartProxy` và ghi vào nhật ký đường dẫn đang dùng. Nếu cạnh exe có sẵn `blocked.txt`, lần đầu app chép file đó sang AppData. Từ lần sau app dùng bản trong AppData và không chép đè nữa. Bấm nút thư mục ở góc trên để mở thư mục app đang lưu trong Explorer.

| File | Nội dung |
|---|---|
| `config.ini` | Các ô đã nhập trong app. |
| `learned.txt` | Trang app **tự phát hiện** bị chặn. Cứ 30 phút app thử đi thẳng lại. Hết bị chặn thì app tự xóa trang khỏi file. |
| `blocked.txt` | Trang **luôn** đi qua tailnet, kể cả subdomain. Thêm bằng nút "Luôn đi vòng" trong app, hoặc sửa file. |
| `direct.txt` | Trang **không bao giờ** đi qua tailnet, kể cả subdomain. Dùng cho tên miền nội bộ. Thêm bằng nút "Không đi vòng" trong app, hoặc sửa file. |
| `devices.txt` | Máy ở xa: các thiết bị được dùng máy này, mỗi dòng một IP Tailscale. |
| `ports.txt` | Máy ở xa: các cổng muốn mở lại, mỗi dòng một số (xem "Bảo mật"). Bạn tự tạo file này; tắt rồi bật lại app để áp dụng. |

## Máy ở xa là Linux (VPS)

File .exe chỉ chạy trên Windows. Trên Linux, dùng bản Python có sẵn. Bản này tương thích với bản C#:
```
python3 smartproxy.py --serve 100.101.102.103:1080
```

Bản Python hỏi lệnh `tailscale ip` để chắc địa chỉ này là IP Tailscale của máy, nên Tailscale phải đang bật. Thiết bị chưa được phép bị từ chối và ghi vào log: thêm IP của nó thành một dòng trong `devices.txt` cạnh `smartproxy.py`, không cần chạy lại.

## Cách app quyết định

- Với mỗi trang, app thử đi thẳng trước. Trang bị coi là chặn khi: không kết nối được, bị ngắt kết nối, không trả lời trong 4 giây, hoặc trả về thứ không phải TLS (trang chặn của nhà mạng).
- Tên miền được phân giải DNS ở máy ở xa, nên kiểu chặn bằng DNS cũng vượt được.
- **Khi đang bật VPN:** DNS của VPN có thể trả về IP nội bộ (10.x, 172.16–31.x, 192.168.x) mà chính VPN đó không vào được. Khi đi thẳng thất bại và IP là IP nội bộ, app hỏi DNS công cộng 1.1.1.1 rồi thử IP công cộng trước khi đi qua tailnet. Nếu vào được, app nhớ IP đó 30 phút: lần đầu chờ khoảng 4 giây, các lần sau vào ngay. Log ghi dòng `DNS <tên>: <IP nội bộ> ... -> dùng <IP công cộng>`. Bước này không đi qua máy ở xa, nên vẫn chạy khi máy đó đang tắt. Bản Python `smartproxy.py` cũng có bước này; log của nó ghi `DNS <tên>: <IP nội bộ> (local/VPN DNS) unreachable -> using <IP công cộng> (public DNS)`.

## Dùng trong mạng công ty

App đi vòng qua lớp chặn web, nên hãy hỏi bộ phận IT trước khi dùng trên máy hoặc mạng công ty. App có hai lớp bảo vệ, bản Python cũng có:

- **Danh sách không đi vòng (`direct.txt`):** app chỉ mở các trang này qua mạng hiện tại (kể cả proxy của mạng). Trang lỗi thì báo lỗi, app không gửi tên miền tới máy ở xa hay DNS công cộng 1.1.1.1. Danh sách này thắng `blocked.txt`. Một số địa chỉ tự động được coi như vậy, không cần thêm: IP nội bộ, tên không có dấu chấm (`nas`) và đuôi `.local`, `.localhost`, `.lan`, `.internal`, `.home.arpa`. Tên miền nội bộ khác (ví dụ `noibo.congty.vn`) thì bạn phải thêm tay. Đừng thêm trang đang cần DNS công cộng để vào được khi bật VPN.
- **Chế độ Máy ở xa không mở địa chỉ nội bộ:** app từ chối mạng riêng (10.x, 172.16–31.x, 192.168.x), chính máy đó và các máy khác trong tailnet, kể cả khi tên miền trỏ về các địa chỉ này. Thiết bị cùng mạng con IPv6 với máy ở xa cũng bị từ chối, dù IP của nó là công cộng. Nhật ký ghi `TỪ CHỐI`. App cũng từ chối IP công cộng của mạng nhà, vì router có thể mở trang quản trị ở đó. App không nhận ra mạng nội bộ dùng dải IP công cộng nằm sau router khác. Vì vậy vẫn không nên chạy chế độ này trên máy công ty.

## Bảo mật

- **Cổng không dùng cho web:** máy ở xa từ chối các cổng hay bị mã độc lợi dụng, như chia sẻ file (445), Remote Desktop (3389), SSH (22), gửi thư (25). Cần cổng nào thì thêm số cổng vào `ports.txt`. Cổng web lạ như 5443, 8080 vẫn dùng được.
- **IP công cộng của mạng nhà:** khi chạy chế độ Máy ở xa, app hỏi dịch vụ DNS của OpenDNS (`myip.opendns.com`) khoảng 10 phút một lần khi có kết nối. Nếu không hỏi được, app ghi vào nhật ký và không chặn được IP đó.
- **Trang HTTP không mã hóa:** máy ở xa đọc và sửa được các trang này. Bật "Không gửi trang HTTP qua máy ở xa" để chúng không bao giờ đi vòng; trang HTTP bị chặn khi đó sẽ không mở được. Bản Python dùng `--no-http-detour`.
- **Bản cập nhật có chữ ký:** "Cập nhật ngay" chỉ cài file có chữ ký của khóa phát hành. Khóa này không nằm trên GitHub, nên chiếm được tài khoản GitHub cũng không đẩy được bản giả qua nút đó. File tải tay thì app không kiểm tra giúp được.
- App không bảo vệ được kết nối trực tiếp giữa các máy trong tailnet, hay máy đã bị nhiễm mã độc.

**Khi phát hành bản mới:** build bản Release, chạy `powershell -ExecutionPolicy Bypass -File tools\sign-release.ps1`, rồi tải cả `SmartProxy.exe` và `SmartProxy.exe.sig` lên bản phát hành. Khóa riêng nằm ở `%USERPROFILE%\.smartproxy\release-key.txt`: đừng đưa lên mạng, và hãy giữ một bản sao ở nơi khác. Mất khóa thì mọi máy phải cập nhật tay một lần.

## Nếu mất mạng sau khi app bị tắt đột ngột

Nếu app bị tắt đột ngột, Windows có thể vẫn trỏ proxy vào app, nên mất mạng.

Cách sửa:
- Mở lại app. App tự phát hiện và tắt proxy còn sót lại.
- Hoặc tự tắt: **Settings → Network & internet → Proxy → Manual proxy setup → Off**.

## Giới hạn

- Trang HTTP thường (không phải HTTPS): app chỉ chuyển hướng khi không kết nối được. App không gửi lại request, để tránh gửi form hai lần.
- Ứng dụng không dùng proxy hệ thống của Windows (một số game, app desktop) sẽ không đi qua SmartProxy.
- Nếu nhà mạng làm chậm một trang mà không chặn hẳn, app không phát hiện được. Hãy thêm trang đó vào danh sách "luôn".

## Phát hành bản mới (GitHub Releases)

Các bản phát hành nằm ở mục **Releases** của một repo GitHub. Tab **Thông tin** trong app đọc bản mới nhất từ đó, mỗi khi bạn bấm "Kiểm tra cập nhật", 5 giây sau khi mở app, rồi cứ 24 giờ một lần. Khi có bản mới, app báo trong nhật ký và hiện chấm đỏ trên tab Thông tin. App **không tự cập nhật khi bạn chưa bấm**. Mỗi lần kiểm tra, app gửi đến `api.github.com` đúng một request có User-Agent `SmartProxy-update-check`, không gửi kèm dữ liệu gì khác.

**Cập nhật lên bản mới:** bấm **Cập nhật ngay** ở tab Thông tin. App:
1. tải `SmartProxy.exe` của bản mới vào cạnh file exe, tên `SmartProxy.new.exe`;
2. kiểm tra mã SHA-256 mà GitHub công bố cho file đó, và kiểm tra phiên bản ghi trong file đúng là bản mới. Sai thì app xóa file tải về và giữ nguyên bản cũ;
3. tắt proxy, trả lại proxy Windows, đổi tên file đang chạy thành `SmartProxy.old.exe`, đặt file mới vào chỗ cũ rồi mở lại app. Nếu proxy đang bật, bản mới tự bật lại. Bản mới xóa `SmartProxy.old.exe` khi khởi động.

Cài đặt và danh sách trang vẫn giữ nguyên. Mã SHA-256 bắt được file hỏng hoặc bị tráo trên đường tải, nhưng cũng lấy từ GitHub, nên không chống được trường hợp tài khoản GitHub bị chiếm (muốn vậy phải ký số file exe).

Nút này chỉ hiện khi bản phát hành có đính kèm `SmartProxy.exe` (GitHub tự tính SHA-256 khi tải file lên). Nếu không cập nhật được, ví dụ vì thư mục của app không ghi được, app báo lý do; khi đó bấm **Mở trang tải bản mới**, tải `SmartProxy.exe`, chuột phải icon SmartProxy ở khay → **Thoát** (bấm × chỉ ẩn app, nên Windows sẽ báo file đang được dùng), thay file cũ rồi mở lại. Bản 1.2.0 trở về trước chưa có nút này, nên phải cập nhật tay một lần.

**Thiết lập một lần**
1. Repo công khai: https://github.com/MVB-Ilah/SmartProxy (chứa cả mã nguồn). Repo phải công khai thì app mới đọc được bản mới mà không cần đăng nhập.
2. `DefaultRepo` trong `SmartProxy/Updates.cs` đã đặt là `"MVB-Ilah/SmartProxy"`. Nếu để trống, tab Thông tin sẽ ghi "Bản này chưa gắn nơi phát hành bản mới".

**Mỗi lần ra bản mới**
1. Tăng `<Version>` trong `SmartProxy/SmartProxy.csproj`, ví dụ `1.1.0`.
2. Build và chạy test (xem mục bên dưới).
3. Trên GitHub, vào **Releases → Draft a new release**:
   - Tag phải là `v` cộng đúng phiên bản trong csproj, ví dụ `v1.1.0`.
   - Đính kèm file `SmartProxy.exe`.
   - Không đánh dấu pre-release (GitHub không tính pre-release là bản mới nhất).
   - Bấm **Publish**.
   - Nếu có GitHub CLI thì dùng lệnh: `gh release create v1.1.0 SmartProxy\bin\Release\net48\SmartProxy.exe --title "SmartProxy 1.1.0" --notes "..."`

Link tải này luôn trỏ tới bản mới nhất, dùng để chia sẻ:
`https://github.com/MVB-Ilah/SmartProxy/releases/latest/download/SmartProxy.exe`

## Build và test

Cần .NET SDK (bản 6 trở lên):
```
dotnet build SmartProxy -c Release              # -> SmartProxy\bin\Release\net48\SmartProxy.exe
dotnet run --project SmartProxy.Tests -c Release                                                # test lõi (~10 giây)
dotnet run --project SmartProxy.Tests -c Release -- --ui SmartProxy\bin\Release\net48\SmartProxy.exe   # + test giao diện (~35 giây)
python -m unittest test_smartproxy -v           # bản Python cho Linux
```

- Test lõi gồm: quyết định đi thẳng hay đi vòng, các kiểu chặn (reset, timeout, trang chặn, từ chối kết nối), HTTP/CONNECT, SOCKS5 server, truyền 8 MB không sai byte nào, 100 kết nối song song, các file danh sách, và đặt/trả proxy Windows. Phần proxy Windows dùng một khóa registry riêng cho test, không đụng cài đặt thật.
- Test giao diện mở `SmartProxy.exe` thật rồi bấm nút, nhập ô và kiểm tra trạng thái như người dùng. Công tắc "Tự đặt proxy cho Windows" được tắt trước khi chạy, nên cài đặt mạng thật không bị đổi. Trong lúc chạy đừng dùng chuột hay bàn phím.

## Giấy phép

Mã nguồn phát hành theo [giấy phép MIT](LICENSE): ai cũng được dùng, sửa, chia sẻ và bán lại, kể cả trong sản phẩm thương mại, miễn là giữ lại thông báo bản quyền và nội dung giấy phép. Phần mềm được cung cấp nguyên trạng, không có bảo hành.
