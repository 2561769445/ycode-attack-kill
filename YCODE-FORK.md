# YCode 浜屽紑璇存槑锛堝熀浜?ARTEX 0.3.23锛?
> 鏈枃浠惰鏄?YCode 鐩稿涓婃父 ARTEX 0.3.23 鐨勫叏閮ㄦ敼鍔ㄣ€傝鍙瘉锛圓GPL-3.0锛変笌浣跨敤闄愬埗涓嶅彉锛?> **浠呬緵鎺堟潈娴嬭瘯涓庢湰鍦伴殧绂婚獙璇佺幆澧冧娇鐢?*銆?
## 1. 鍝佺墝鎹㈣锛圷Code锛?
| 浣嶇疆 | 鏀瑰姩 |
|---|---|
| `web/public/logo.png` / `logo.svg` | 鍏ㄦ柊 YCode 寰芥爣锛堟繁钃濈传娓愬彉 + 闈掔传娓愬彉 Y + YCODE 瀛楁爣锛?|
| `web/public/logo-panel.png`锛堟柊澧烇級 | 閫忔槑搴曠櫧鑹插彉浣擄紝鐢ㄤ簬鐧诲綍/鍒濆鍖栭〉宸︿晶闈㈡澘 |
| `web/src/app/icon.png` / `favicon.ico` | 鍦嗚搴旂敤鍥炬爣锛?12 PNG / 澶氬昂瀵?ICO锛?|
| `web/src/config/app-config.ts` | 鍚嶇О YCode銆佹爣棰樸€孻Code 鈥?鑷富娓楅€忔祴璇曟帶鍒跺彴銆?|
| 鐧诲綍/鍒濆鍖?渚ц竟鏍?鏀瑰瘑寮圭獥 | 鏂囨涓庣敤鎴峰悕鏄剧ず鏀逛负 YCODE |
| `server/auth.go` | 鐧诲綍鐢ㄦ埛鍚嶅悓鏃舵帴鍙?`YCODE` 涓庢棫 `ARTEX`锛堝ぇ灏忓啓涓嶆晱鎰燂紝鍏煎宸叉湁鑴氭湰锛?|
| `cmd/artex/main.go` | 鍚姩 banner 鎹负 YCODE ASCII锛涚増鏈彿 `0.3.23-ycode` |
| 鎶ュ憡妯℃澘锛坢ock锛?README | 鍝佺墝鏂囨鏇存柊 |

淇濈暀涓嶅姩锛堝姛鑳芥€ч敭鍚嶏紝鏀瑰悕浼氬鑷村凡鐧诲綍浼氳瘽/鍋忓ソ涓㈠け锛夛細`artex_token`銆乣artex_chat_send_mode` 绛?localStorage/cookie 閿€傚彲鎵ц鏂囦欢鍚嶄粛涓?`artex(.exe)`锛宍start.sh`/`start.bat` 涓庤嚜鏇存柊鍥炴粴
鏈哄埗渚濊禆璇ュ悕绉般€?
**涓€閿洿鏂颁繚鎶?*锛氱増鏈彿甯?`-ycode` 鍚庣紑锛宍selfupdate.CompareVersions` 鍒や负涓嶅彲姣旇緝 鈫?椤甸潰銆屼竴閿洿鏂般€嶈嚜鍔ㄧ鐢紝涓嶄細琚笂娓?ARTEX 鍙戝竷鍖呰鐩栦簩寮€鐗堛€傝鍗囩骇浜屽紑鐗堣閲嶆柊缂栬瘧鏇挎崲銆?
## 2. 鍐呯綉绾垫繁涓€鏉￠緳鑳藉姏锛堟牳蹇冨寮猴級

### 2.1 鍐呯綉/Web 鏀诲嚮闈㈠師瀛愬伐鍏凤紙Go 瀹炵幇锛宍agent/tools_net.go` + `agent/tools_web.go` + `agent/tools_dns.go` + `agent/tools_ssh.go`锛?
| 宸ュ叿 | 璇存槑 | 榛樿缁戝畾 |
|---|---|---|
| `expand_cidr` | CIDR / IP 鑼冨洿 / 鍗?IP 鈫?IP 鍒楄〃锛堝幓閲嶃€乴imit 鎴柇锛孖Pv4/IPv6锛?| worker銆乸entest |
| `tcp_probe` | 骞跺彂 TCP 杩為€氭帰娴?+ banner 鎶撳彇锛圚TTP 绔彛鏃犲洖鏄炬椂鍙?HEAD锛夛紱绔彛棰勮 top100/web/db/win/nix锛涜繑鍥炲紑鏀剧鍙ｄ笌鏈嶅姟鍒濆垽锛岄棴鍚堢鍙ｄ粎璁℃暟 | worker銆乸entest |
| `dir_probe` | 鍗曚釜 Web 鏍圭殑鏁忔劅璺緞/绠＄悊闈?淇℃伅娉勯湶闈㈠彧璇?GET 鎽稿簳锛坰ensitive 棰勯泦绾?150 鏉★細admin 鍚庡彴銆?git/.env/.svn銆乤ctuator/druid/swagger銆佸浠藉帇缂╁寘銆侀厤缃棩蹇楃瓑锛?01/403 鏍囨敞銆屽瓨鍦ㄤ絾鍙楅檺銆嶏紝404 杩囨护锛?*鐩爣涓嶅彲杈炬椂鎶ラ敊鑰岄潪浼鎴?0 鍛戒腑**锛夛紱**榛樿璧板綍鍒朵唬鐞嗭紝鎺㈡祴娴侀噺杩涙祦閲忓簱鍙洖鐪嬩綔涓鸿瘉鎹?* | worker銆乸entest |
| `subdomain_probe` | 涓诲姩瀛愬煙鏋氫妇锛氬唴缃害 200 甯歌瀛愬煙瀛楀吀 DNS 瑙ｆ瀽 + **娉涜В鏋愭娴?*锛堥殢鏈哄瓙鍩熷彲瑙ｆ瀽 鈫?鑷姩鏍囨敞骞舵寜 IP 鍘诲櫔锛夛紱鏀寔 resolver 鎸囧畾鍐呯綉 DNS 鏋氫妇鍐呴儴鍩熷悕 | worker銆乸entest |
| `ssh_check` | SSH 鍑嵁澶嶇敤楠岃瘉锛堢敤鎴?鍙ｄ护/绉侀挜锛屼覆琛岄€愪釜銆佹瘡缁勫悎涓€娆″皾璇曘€佸崟娆?鈮?0 缁勫悎銆?*鍚岀敤鎴峰け璐モ墺3 娆¤嚜鍔ㄨ烦杩囩殑闃查攣瀹氬厹搴?*锛涜繑鍥炲彲鐧诲綍/璁よ瘉澶辫触/涓嶅彲杈?+ 鏈嶅姟绔増鏈級鈥斺€旀í鍚戠Щ鍔ㄦ渶鍏抽敭涓€璺崇殑宸ュ叿鍖?| worker銆乸entest |

- 涓嶄緷璧?nmap/澶栭儴瀛楀吀锛孌ocker/瑁告満寮€绠卞嵆鐢紱鎺㈡祴涓婇檺鍐呯疆锛坔osts鈮?12銆乭ost脳port鈮?5536銆佽矾寰勨墹300銆佸苟鍙戞俯鍜岋級闃插け鎺с€?- 鏂板簱鐢?`BuiltinToolSeeds` 鑷姩缁戝畾锛?*鑰佸簱鍗囩骇鍚庡悓鏍风敓鏁?*锛堟柊宸ュ叿琛岄娆℃彃鍏ュ嵆甯﹂粯璁ょ粦瀹氾級銆?- 鍗曞厓娴嬭瘯锛歚agent/tools_net_test.go`锛堝睍寮€姝ｇ‘鎬?鎴柇/闈炴硶杈撳叆銆佹湰鍦扮洃鍚鍙ｆ帰娴嬩笌 banner 鎶撳彇銆乭ttptest 鍛戒腑/404 杩囨护/鏍囬鎻愬彇銆乶il store 鍥炲綊锛夈€?
### 2.1b 涓ュ娣辨寲鏉′护锛堜笉鍋锋噿鏉℃锛宍agent/prompt_thorough.go`锛?
code-owned 娉ㄥ叆锛堝悓 2.3 鏈哄埗锛屽崌绾у嵆鐢熸晥銆丏B 缂栬緫鍒犱笉鎺夛級锛屾妸銆屾瘡娆℃祴缁嗐€嶈惤鎴愬彲鏍稿鐨勬満姊拌绾︼細

- **worker 绌峰敖闂ㄦ**锛氬垽銆屾璺€嶅墠蹇呴』瀹屾垚鎵嬫绌峰敖锛堝弬鏁?璺緞/鏂规硶鍙樹綋銆佺紪鐮佷笌澶у皬鍐欍€佽璇佸墠闈€佺粫杩囨墜娉曪級锛涘惁瀹氱粨璁哄繀椤婚檮銆愬凡璇曟墜娈垫竻鍗曘€戝惁鍒欒鍚屾湭鎺㈡槑锛?*鏀跺熬姹囨姤寮哄埗涓夋寮?*锛堝凡娴嬫竻鍗?/ 鏈祴鍙婂師鍥?/ 缁撹涓庝緷鎹級锛涙鏁伴绠椾紭鍏堣姳鍦ㄧ┓灏斤紱姣忎釜鐩爣鍔ㄦ墜鍓嶅厛杩囨渶灏忔竻鐐癸紙鎸囩汗/鍏ュ彛/鍙傛暟/璁よ瘉闈?+ dir_probe锛夈€?- **planner 娣卞害鎶婂叧**锛?*闆朵骇鍑虹殑 done 鎰忓浘瑙嗕负鏈畬鎴?*锛堢湅 trace 鍖哄垎鐪熺┓灏戒笌鎺㈡祬浜嗭紝榛樿閲嶆淳鏇村叿浣撴剰鍥撅級锛涘惁瀹?fact 鏃犳墜娈垫竻鍗曚竴寰嬫寜鏈帰鏄庢淳澶嶆牳锛涢珮鍗?finding 鏀跺畼鍓嶈鏈夌嫭绔嬪鐜帮紱姣忎釜鏂拌祫浜ч娆¤娴嬭嚦灏戣鐩栨寚绾?鍏ュ彛/鍙傛暟/璁よ瘉闈箣涓€銆?- **pentest 缁嗚嚧寰?*锛氭灇涓惧厛琛屻€佺┓灏藉啀鍒ゆ銆佸弻璺緞楠岃瘉銆佹敹灏句笁娈靛紡銆?
### 2.2 `intranet-pivot` 鎶€鑳斤紙`skills/intranet-pivot/`锛?
鍐呯綉绾垫繁鏂规硶璁?+ 4 涓函 Python3 鏍囧噯搴撹剼鏈紙ARTEX 瀹瑰櫒鑷甫 python3锛岄浂渚濊禆锛夛細

```
鈶犵珛瓒崇偣淇℃伅鏀堕泦 鈫?鈶＄綉娈靛彂鐜颁笌瀛樻椿鎽稿簳 鈫?鈶㈡湇鍔¤瘑鍒笌鏀诲嚮闈㈡竻鐐?鈫?鈶ｅ嚟鎹幏鍙?鈫?鈶ゅ嚟鎹鐢?妯悜楠岃瘉 鈫?鈶ユ潈闄愭彁鍗囨灇涓?鈫?鈶﹂毀閬撴帴鍏?鈫?鍥炲埌鈶★紙涓嬩竴璺崇旱娣憋級
```

| 鏂囦欢 | 鍐呭 |
|---|---|
| `SKILL.md` | 涓€鏉￠緳閾捐矾銆佹瘡闃舵鐨勫懡浠や笌鍒ゆ柇鏍囧噯銆佽褰曠邯寰嬩笌绾㈢嚎 |
| `reference.md` | 缃戞鏉ユ簮鍙俊搴﹁〃銆佸垽娲绘爣鍑嗐€佹湇鍔′紭鍏堢骇鎵撳垎銆佸嚟鎹鐢ㄧ煩闃点€佹彁鏉冩灇涓炬竻鍗曘€侀毀閬撶邯寰嬨€佽祫浜у寲瀵圭収琛?|
| `scripts/cidr_expand.py` | 缃戞灞曞紑锛圝SON 杈撳嚭锛?|
| `scripts/sweep_alive.py` | TCP 澶氱鍙ｅ垽娲?|
| `scripts/port_scan.py` | 骞跺彂绔彛鎵弿 + banner |
| `scripts/service_probe.py` | 楂樹环鍊兼湇鍔″彧璇绘牳鏌ワ紙Redis PING/INFO銆丮emcached version銆丮ongoDB hello銆丒S 闆嗙兢淇℃伅銆丠TTP 闈㈡澘鎸囩汗锛?|

- 榛樿瀵?`worker`銆乣pentest` 鍙锛坄db/db.go` 鐨?`builtinSkillVisibility` 鎾锛岃€佸簱鍗囩骇鍚屾牱鐢熸晥锛夛紝
  鍙湪 Agent 绠＄悊涓寜闇€璋冩暣銆?- 绾㈢嚎鍐呭缓锛氭巿鏉冭寖鍥翠紭鍏堛€佷笉鐮村潖銆佷笉鐣欏悗闂ㄣ€佺垎鐮撮檺閫熼槻閿佸畾銆侀毀閬撶敤瀹屽嵆鎾ゃ€?
### 2.3 鎻愮ず璇嶅寮猴紙code-owned锛屽崌绾у嵆鐢熸晥锛?
`agent/prompt_intranet.go`锛堝唴缃戠旱娣变綔鎴樻潯浠わ級涓?`agent/prompt_thorough.go`锛堜弗瀹℃繁鎸?鏉′护锛夛紝鎸変唬鐮佹敞鍏ワ紙涓庢祦閲忓伐鍏锋銆佷腑闂翠骇鐗╄绾︽鍚屼竴鏈哄埗锛?*涓嶅彈 DB 鎻愮ず璇嶇紪杈戝奖鍝嶏紝
鑰佸簱涔熺敓鏁?*锛夛細

- worker锛坄workerSystem`锛夛細鍏堟湰鏈哄悗杩滅▼銆佸嚟鎹紭鍏堜簬鍒╃敤銆佷竴鏉￠摼璧伴€忋€佺孩绾匡紱绌峰敖闂ㄦ銆?  鍚﹀畾缁撹璇佹嵁涔夊姟銆佹敹灏句笁娈靛紡銆佺粏鑷撮粯璁ゅ€笺€?- planner锛坄plannerSystem`锛夛細绾垫繁閾炬媶涓茶鎰忓浘銆佹繁搴︿紭鍏堛€佽寖鍥村涓嶆淳鎰忓浘锛涢浂浜у嚭鎰忓浘
  閲嶆淳銆佸惁瀹氱粨璁哄鏍搁棬妲涖€侀噸瑕佸彂鐜扮嫭绔嬪鐜般€?- pentest锛坄chatSystem`锛屼粎璇?agent锛夛細solo 鐗堢旱娣遍摼 + 缁嗚嚧寰嬶紙鏋氫妇鍏堣/绌峰敖鍐嶅垽姝?鍙岃矾寰?  楠岃瘉/鏀跺熬涓夋寮忥級銆?
## 3. 瀹夊叏瀹¤涓庡姞鍥猴紙绗簩寮€锛?
瀵瑰叏搴撳仛浜嗕竴杞畨鍏ㄥ璁★紙SQL/鍛戒护娉ㄥ叆銆佽矾寰勭┛瓒?zip-slip銆丼SRF銆佽璇佷細璇濄€丆ORS銆佸瘑閽ュ鐞嗐€佸墠绔?XSS锛夛紝缁撹涓庝慨澶嶏細

**鍙戠幇骞朵慨澶嶏細**
- **CORS 鍏ㄥ紑**锛坰erver.go `cors()` 瀵规墍鏈?API 杈撳嚭 `Access-Control-Allow-Origin: *`锛夆啋 鏀剁揣涓轰粎鍥炵幆寮€鍙戦厤瀵癸紙localhost:5173鈫?787锛夌簿纭弽灏?鍑嵁锛涘叾浣欐潵婧愪笉鍙戜换浣?CORS 澶淬€傚洖褰掓祴璇?`TestCORSTightened`銆?- **璁よ瘉绔偣鏃犻槻鐖嗙牬**锛坙ogin/change-password/Basic 闂ㄧ鍙鍏綉鍦ㄧ嚎鐖嗙牬锛夆啋 鏂板 `server/ratelimit.go` 婊戝姩绐楀彛闄愭祦鍣細鎸夋潵婧?IP锛?5 鍒嗛挓绐楀彛 8 娆″け璐ュ皝 10 鍒嗛挓锛屾垚鍔熷嵆娓呴浂锛涘皝绂佹湡涓嶅啀鍋?bcrypt銆傞棬绂佸彧瀵广€屾彁渚涗簡鍑嵁浣嗛敊璇€嶈鏁帮紙鏃犲嚟鎹殑姝ｅ父娴忚鍣ㄨ川璇笉璁★紝閬垮厤璇皝鑷繁锛夈€傛祴璇?`TestAuthLimiter*`/`TestBasicAuthGate` 鍏ㄧ豢銆?- 淇杩囩▼涓嚜鏌ュ彂鐜板苟绾犳涓€涓嚜寮曞叆 bug锛氭渶鍒濇妸鏃犲嚟鎹川璇篃璁′负澶辫触浼氬鑷存甯哥敤鎴峰埛鏂伴〉闈㈣璇皝鈥斺€斿凡淇苟鍥炲綊銆?
**瀹¤纭瀹夊叏锛堟棤闇€淇敼锛夛細**
- SQL锛氬叏閮ㄨ蛋 pgx 鍙傛暟鍖栵紱鎵弿鍒扮殑 Sprintf 鎷兼帴鍧囦负甯搁噺鍒楀悕/鐧藉悕鍗?ORDER BY锛坄db/finding_cases.go`锛夋垨鍗犱綅绗︽瀯閫狅紙`IN ($1...)`锛夈€?- 璺緞绌胯秺锛歚chatUpload`锛圔ase+姝ｅ垯锛夈€乣workspace wsResolve`锛坮ooted Clean+鍓嶇紑鍙屾煡锛夈€佹妧鑳戒笂浼?`skillRelPath`锛堝瓧绗︾櫧鍚嶅崟+鏄惧紡鎷?`..`锛夈€佷换鍔″綊妗ｈВ鍘嬶紙Clean+IsAbs+Rel 涓夐噸鏌ワ級鍧囦负鏁欑涔︾骇闃叉姢銆?- zip-slip/zip 鐐稿脊锛氭妧鑳戒笂浼犳湁 20MB 浣撶Н銆佹潯鐩暟銆佽В鍘嬫柟娉曠櫧鍚嶅崟涓庡師瀛愪氦鎹紱褰掓。瑙ｅ帇鏈夐€愭潯鏍￠獙銆?- JWT锛?2 瀛楄妭闅忔満 key銆?600 鏉冮檺銆佸凡浠庡彲娴忚宸ヤ綔鍖鸿縼鍑猴紱Basic 闂ㄧ cookie HttpOnly+SameSite=Strict+鍙椾紬/鐗堟湰鏍￠獙+鐙珛绛惧悕 key銆?- 瀵嗙爜锛歜crypt 瀛樺偍锛涜緭鍏ユ牎楠岄暱搴﹁竟鐣屻€?- 鍓嶇锛氭棤 `dangerouslySetInnerHTML`锛堜粎涓婚寮曞鑴氭湰闈欐€佹敞鍏ワ級锛泃oken 瀛?localStorage 灞?SPA 鏍囧噯鍙栬垗锛圶SS 闈㈤潬鏃犵涓夋柟鑴氭湰缂撹В锛夈€?
**宸茬煡鍙栬垗锛堣褰曞湪妗堬級锛?*
- SSE 鐢?`?token=` 浼犻€掞紙娴忚鍣?EventSource 鏃犳硶甯?header锛夛紱搴旂敤涓嶆墦璇锋眰鏃ュ織锛屾硠闇查潰灏忋€?- `enrich`/`mcphttp`/`dir_probe` 瀵硅嚜閰嶇洰鏍囪烦杩?TLS 鏍￠獙锛氭帰娴?鑷缓鍐呯綉鏈嶅姟鍦烘櫙鐨勫埢鎰忓彇鑸嶃€?- 闄愭祦鍣ㄤ负鍗曟満鍐呭瓨鐗堬紙閲嶅惎娓呴浂锛夛紱涓婂弽浠ｅ悗闇€鏀圭敤鍙俊 XFF銆?
## 4. 楠岃瘉鐘舵€?
- `go build ./...` 閫氳繃锛圙o 1.26.10锛寃indows/amd64锛夈€?- `go vet` 閫氳繃锛沗go test ./agent -run "TestExpandCIDR|TestTCPProbe|TestDirProbe|TestDomainToolsSurviveNilStores"` 閫氳繃銆?- 鍓嶇 `NEXT_EXPORT=1 next build` 闈欐€佸鍑洪€氳繃锛圢ode 24锛夛紱鐧诲綍椤靛惈 YCode 鍝佺墝涓?YCODE 鐢ㄦ埛鍚嶃€?- 鍚姩鍐掔儫锛歒CODE banner + `0.3.23-ycode` 鐗堟湰杈撳嚭姝ｅ父锛堝畬鏁?HTTP 鏈嶅姟闇€ PostgreSQL锛夈€?- 鎶€鑳借剼鏈?`py_compile` + 鏈満鍐掔儫閫氳繃銆?
## 4. 鏋勫缓

涓庝笂娓镐竴鑷达紙`build.sh --release` 浜т簲骞冲彴鍖咃級锛屽崟鏈洪獙璇侊細

```bash
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist        # Windows: xcopy /e /i /y web\out server\webui\dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./start.sh                              # Windows: start.bat
```

## 5. 宸茬煡鍙栬垗

- 涓€閿洿鏂板涓婃父浠撳簱涓嶅彲鐢紙鏈夋剰涓轰箣锛岄槻瑕嗙洊锛夛紱鐗堟湰姣旇緝闈㈡澘浼氭樉绀哄紑鍙戠増鏈€?- `tcp_probe`/鑴氭湰鐨?banner 鎶撳彇瀵?TLS 绔彛锛?43 绛夛級鍙祴杩為€氫笉瑙ｆ瀽璇佷功鍐呭锛涙繁鍏ヨ瘑鍒氦缁?  nmap/worker 鐨?Bash 宸ュ叿銆?- 鐧诲綍鐢ㄦ埛鍚嶅吋瀹?`YCODE`/`ARTEX`锛岀晫闈㈠彧鏄剧ず `YCODE`銆?