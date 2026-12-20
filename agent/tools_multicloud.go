package agent

// 多云 AK/SK 有效性验证（纯 Go 标准库，随二进制分发）：
//   腾讯云   TC3-HMAC-SHA256（STS GetCallerIdentity）+ CVM 枚举
//   AWS     AWS4-HMAC-SHA256（STS GetCallerIdentity）+ S3 枚举
//   华为云   SDK-HMAC-SHA256（OS-CREDENTIAL 列表）+ ECS 枚举（需 project_id）
//   火山引擎  HMAC-SHA256（IAM ListUsers）
//   Azure   服务主体 client_credentials（OAuth v2）+ 订阅枚举
//   GCP     服务账号 JSON → JWT RS256 → access_token + 项目枚举
// 阿里云请用 aliyun_ak_check（RPC v1 签名）。

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

func mcSHA256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func mcHMAC(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func mcHexLower(key, data []byte) string {
	return hex.EncodeToString(mcHMAC(key, data))
}

var mcHTTPClient = &http.Client{Timeout: 25 * time.Second}

func mcDo(method, url string, headers [][2]string, body string) (int, string, error) {
	var req *http.Request
	var err error
	if body == "" && method == "GET" {
		req, err = http.NewRequest(method, url, nil)
	} else {
		req, err = http.NewRequest(method, url, strings.NewReader(body))
	}
	if err != nil {
		return 0, "", err
	}
	for _, h := range headers {
		req.Header.Set(h[0], h[1])
	}
	resp, err := mcHTTPClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(b), nil
}

// ---------- 腾讯云 TC3-HMAC-SHA256 ----------

func mcTC3Sign(ak, sk, service, host, action, body, region string) (int, string, error) {
	ts := time.Now().Unix()
	date := time.Unix(ts, 0).UTC().Format("2006-01-02")
	lowerAction := strings.ToLower(action)
	canonical := "POST\n/\n\n" +
		"content-type:application/json; charset=utf-8\n" +
		"host:" + host + "\n" +
		"x-tc-action:" + lowerAction + "\n" +
		"\n" +
		"content-type;host;x-tc-action\n" +
		mcSHA256Hex(body)
	scope := date + "/" + service + "/tc3_request"
	toSign := "TC3-HMAC-SHA256\n" + strconv.FormatInt(ts, 10) + "\n" + scope + "\n" + mcSHA256Hex(canonical)
	kDate := mcHMAC([]byte("TC3"+sk), []byte(date))
	kService := mcHMAC(kDate, []byte(service))
	kSigning := mcHMAC(kService, []byte("tc3_request"))
	sig := hex.EncodeToString(mcHMAC(kSigning, []byte(toSign)))
	auth := fmt.Sprintf("TC3-HMAC-SHA256 Credential=%s/%s, SignedHeaders=content-type;host;x-tc-action, Signature=%s",
		ak, scope, sig)
	url := "https://" + host + "/"
	headers := [][2]string{
		{"Content-Type", "application/json; charset=utf-8"},
		{"X-TC-Action", action},
		{"X-TC-Version", "2018-08-13"},
		{"X-TC-Timestamp", strconv.FormatInt(ts, 10)},
		{"Authorization", auth},
	}
	if region != "" {
		headers = append(headers, [2]string{"X-TC-Region", region})
	}
	return mcDo("POST", url, headers, body)
}

func mcTencent(ak, sk, region string, enum bool, maxItems int) map[string]any {
	out := map[string]any{"provider": "tencent"}
	_, body, err := mcTC3Sign(ak, sk, "sts", "sts.tencentcloudapi.com", "GetCallerIdentity", "{}", region)
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	var resp struct {
		Response struct {
			Arn      string `json:"Arn"`
			Account  string `json:"AccountId"`
			UserId   string `json:"UserId"`
			Type     string `json:"Type"`
			Error    *struct {
				Code string `json:"Code"`
			} `json:"Error"`
		} `json:"Response"`
	}
	_ = json.Unmarshal([]byte(body), &resp)
	if resp.Response.Error != nil {
		code := resp.Response.Error.Code
		v, ok := map[string]string{
			"AuthFailure.SecretIdNotFound":       "AK 不存在（无效凭据）",
			"AuthFailure.SignatureFailure":       "AK 存在但 SK 不匹配",
			"AuthFailure.SignatureExpire":        "签名过期（本机时间偏差过大）",
			"AuthFailure.MFAOperationFailure":    "AK/SK 匹配但需要 MFA",
		}[code]
		if !ok {
			v = code
		}
		out["verdict"] = v
		out["detail"] = clipStr(body, 300)
		return out
	}
	out["valid"] = true
	out["identity"] = map[string]any{
		"arn": resp.Response.Arn, "account_id": resp.Response.Account,
		"user_id": resp.Response.UserId, "type": resp.Response.Type,
	}
	if enum {
		region = strings.TrimSpace(region)
		if region == "" {
			region = "ap-guangzhou"
		}
		st2, b2, err2 := mcTC3Sign(ak, sk, "cvm", "cvm.tencentcloudapi.com", "DescribeInstances",
			fmt.Sprintf(`{"Limit":%d,"Offset":0}`, maxItems), region)
		if err2 == nil && st2 == 200 {
			var cvm struct {
				Response struct {
					InstanceSet []struct {
						InstanceId      string `json:"InstanceId"`
						InstanceName    string `json:"InstanceName"`
						PublicIpAddress []string `json:"PublicIpAddress"`
						PrivateIp       []string `json:"PrivateIpAddresses"`
					} `json:"InstanceSet"`
					Total int `json:"TotalCount"`
				} `json:"Response"`
			}
			if json.Unmarshal([]byte(b2), &cvm) == nil {
				inst := []map[string]any{}
				for _, i := range cvm.Response.InstanceSet {
					inst = append(inst, map[string]any{
						"id": i.InstanceId, "name": i.InstanceName,
						"public": i.PublicIpAddress, "private": i.PrivateIp,
					})
				}
				out["resources"] = map[string]any{"cvm_instances": inst, "total": cvm.Response.Total}
			}
		}
	}
	return out
}

// ---------- AWS SigV4 ----------

func mcSigV4Headers(ak, sk, region, service, host, method, path, query, body string) [][2]string {
	now := time.Now().UTC()
	amzdate := now.Format("20060102T150405Z")
	datestamp := now.Format("20060102")
	payloadHash := mcSHA256Hex(body)
	canonical := method + "\n" + path + "\n" + query + "\n" +
		"host:" + host + "\n" +
		"x-amz-date:" + amzdate + "\n" +
		"\n" +
		"host;x-amz-date" + "\n" +
		payloadHash
	scope := datestamp + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzdate + "\n" + scope + "\n" + mcSHA256Hex(canonical)
	kDate := mcHMAC([]byte("AWS4"+sk), []byte(datestamp))
	kRegion := mcHMAC(kDate, []byte(region))
	kService := mcHMAC(kRegion, []byte(service))
	kSigning := mcHMAC(kService, []byte("aws4_request"))
	sig := hex.EncodeToString(mcHMAC(kSigning, []byte(toSign)))
	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=host;x-amz-date, Signature=%s",
		ak, scope, sig)
	return [][2]string{
		{"Host", host},
		{"X-Amz-Date", amzdate},
		{"Authorization", auth},
	}
}

func mcAWS(ak, sk, region string, enum bool, maxItems int) map[string]any {
	out := map[string]any{"provider": "aws"}
	if region == "" {
		region = "us-east-1"
	}
	host := "sts." + region + ".amazonaws.com"
	body := "Action=GetCallerIdentity&Version=2011-06-15"
	headers := mcSigV4Headers(ak, sk, region, "sts", host, "POST", "/", "", body)
	headers = append(headers, [2]string{"Content-Type", "application/x-www-form-urlencoded"})
	st, body2, err := mcDo("POST", "https://"+host+"/", headers, body)
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	reArn := regexp.MustCompile(`<Arn>([^<]+)</Arn>`)
	reAcct := regexp.MustCompile(`<Account>([^<]+)</Account>`)
	if st != 200 {
		reCode := regexp.MustCompile(`<Code>([^<]+)</Code>`)
		code := ""
		if m := reCode.FindStringSubmatch(body2); m != nil {
			code = m[1]
		}
		v, ok := map[string]string{
			"InvalidClientTokenId":  "AK 不存在（无效凭据）",
			"SignatureDoesNotMatch": "AK 存在但 SK 不匹配",
			"AccessDenied":          "凭据有效但无 STS 权限（视为有效）",
		}[code]
		if !ok {
			v = code
		}
		if code == "AccessDenied" {
			out["valid"] = true
			out["verdict"] = v
		} else {
			out["verdict"] = v
		}
		out["detail"] = clipStr(body2, 300)
		return out
	}
	out["valid"] = true
	idn := map[string]any{"arn": "", "account_id": "", "user_id": ""}
	if m := reArn.FindStringSubmatch(body2); m != nil {
		idn["arn"] = m[1]
	}
	if m := reAcct.FindStringSubmatch(body2); m != nil {
		idn["account_id"] = m[1]
	}
	out["identity"] = idn
	if enum {
		sh := mcSigV4Headers(ak, sk, "us-east-1", "s3", "s3.amazonaws.com", "GET", "/", "", "")
		st3, b3, err3 := mcDo("GET", "https://s3.amazonaws.com/", sh, "")
		if err3 == nil && st3 == 200 {
			reB := regexp.MustCompile(`<Name>([^<]+)</Name>`)
			buckets := reB.FindAllStringSubmatch(b3, -1)
			if len(buckets) > maxItems {
				buckets = buckets[:maxItems]
			}
			bl := []string{}
			for _, b := range buckets {
				bl = append(bl, b[1])
			}
			out["resources"] = map[string]any{"s3_buckets": bl}
		}
	}
	return out
}

// ---------- 华为云 SDK-HMAC-SHA256 ----------

func mcHuawei(ak, sk, region, projectID string, enum bool, maxItems int) map[string]any {
	out := map[string]any{"provider": "huawei"}
	if region == "" {
		region = "cn-north-4"
	}
	now := time.Now().UTC()
	xDate := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	host := "iam.myhuaweicloud.com"
	path := "/v3.0/OS-CREDENTIAL/credentials"
	canonical := "GET\n" + path + "\n\n" +
		"host:" + host + "\n" +
		"x-sdk-date:" + xDate + "\n" +
		"\n" +
		"host;x-sdk-date\n" +
		mcSHA256Hex("")
	toSign := "SDK-HMAC-SHA256\n" + xDate + "\n" + canonical
	sig := mcHexLower([]byte(sk), []byte(toSign))
	auth := fmt.Sprintf("SDK-HMAC-SHA256 Credential=%s/%s/%s/iam/sdk_request, SignedHeaders=host;x-sdk-date, Signature=%s",
		ak, date, region, sig)
	st, body, err := mcDo("GET", "https://"+host+path, [][2]string{
		{"X-Sdk-Date", xDate}, {"Authorization", auth}, {"Host", host},
	}, "")
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	var resp struct {
		ErrorCode string `json:"error_code"`
		ErrorMsg  string `json:"error_msg"`
	}
	_ = json.Unmarshal([]byte(body), &resp)
	if st != 200 || resp.ErrorCode != "" {
		v, ok := map[string]string{
			"IAM.0026": "AK/SK 不匹配或不存在",
			"IAM.0003": "AK 不存在（无效凭据）",
		}[resp.ErrorCode]
		if !ok {
			v = resp.ErrorCode + " " + resp.ErrorMsg
		}
		out["verdict"] = strings.TrimSpace(v)
		out["detail"] = clipStr(body, 300)
		return out
	}
	out["valid"] = true
	out["identity"] = map[string]any{"note": "AK 有效（OS-CREDENTIAL 列表可访问）"}
	if enum && projectID != "" {
		ehost := "ecs." + region + ".myhuaweicloud.com"
		epath := "/v1/" + projectID + "/cloudservers/detail"
		query := "per_page=" + strconv.Itoa(maxItems)
		exDate := time.Now().UTC().Format("20060102T150405Z")
		exCanonical := "GET\n" + epath + "\n" + query + "\n" +
			"host:" + ehost + "\n" +
			"x-sdk-date:" + exDate + "\n" +
			"\n" +
			"host;x-sdk-date\n" +
			mcSHA256Hex("")
		exToSign := "SDK-HMAC-SHA256\n" + exDate + "\n" + exCanonical
		exSig := mcHexLower([]byte(sk), []byte(exToSign))
		exAuth := fmt.Sprintf("SDK-HMAC-SHA256 Credential=%s/%s/%s/ecs/sdk_request, SignedHeaders=host;x-sdk-date, Signature=%s",
			ak, date, region, exSig)
		st2, b2, err2 := mcDo("GET", "https://"+ehost+epath+"?"+query, [][2]string{
			{"X-Sdk-Date", exDate}, {"Authorization", exAuth}, {"Host", ehost},
		}, "")
		if err2 == nil && st2 == 200 {
			var ecs struct {
				Servers []struct {
					Name string `json:"name"`
					ID   string `json:"id"`
				} `json:"servers"`
			}
			if json.Unmarshal([]byte(b2), &ecs) == nil {
				sv := []map[string]any{}
				for _, s := range ecs.Servers {
					sv = append(sv, map[string]any{"id": s.ID, "name": s.Name})
				}
				out["resources"] = map[string]any{"ecs_instances": sv}
			}
		} else {
			out["resources_error"] = clipStr(b2, 200)
		}
	} else if enum {
		out["resources_note"] = "枚举 ECS 需要 project_id 参数"
	}
	return out
}

// ---------- 火山引擎 HMAC-SHA256 ----------

func mcVolc(ak, sk, region string, enum bool, maxItems int) map[string]any {
	out := map[string]any{"provider": "volcengine"}
	if region == "" {
		region = "cn-beijing"
	}
	now := time.Now().UTC()
	xDate := now.Format("20060102T150405Z")
	date := now.Format("20060102")
	host := "open.volcengineapi.com"
	service := "iam"
	query := "Action=ListUsers&Limit=" + strconv.Itoa(maxItems) + "&Version=2018-01-01"
	payloadHash := mcSHA256Hex("")
	canonical := "GET\n/\n" + query + "\n" +
		"host:" + host + "\n" +
		"x-content-sha256:" + payloadHash + "\n" +
		"x-date:" + xDate + "\n" +
		"\n" +
		"host;x-content-sha256;x-date\n" +
		payloadHash
	scope := date + "/" + region + "/" + service + "/request"
	toSign := "HMAC-SHA256\n" + xDate + "\n" + scope + "\n" + mcSHA256Hex(canonical)
	kDate := mcHMAC([]byte(sk), []byte(date))
	kRegion := mcHMAC(kDate, []byte(region))
	kService := mcHMAC(kRegion, []byte(service))
	kSigning := mcHMAC(kService, []byte("request"))
	sig := hex.EncodeToString(mcHMAC(kSigning, []byte(toSign)))
	auth := fmt.Sprintf("HMAC-SHA256 Credential=%s/%s, SignedHeaders=host;x-content-sha256;x-date, Signature=%s",
		ak, scope, sig)
	_, body, err := mcDo("GET", "https://"+host+"/?"+query, [][2]string{
		{"Host", host}, {"X-Date", xDate},
		{"X-Content-Sha256", payloadHash},
		{"Authorization", auth},
	}, "")
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	var resp struct {
		ResponseMetaData struct {
			Error *struct {
				Code string `json:"Code"`
			} `json:"Error"`
		} `json:"ResponseMetaData"`
		Result struct {
			Data []struct {
				UserName string `json:"UserName"`
				DisplayName string `json:"DisplayName"`
			} `json:"data"`
		} `json:"Result"`
	}
	_ = json.Unmarshal([]byte(body), &resp)
	if resp.ResponseMetaData.Error != nil {
		code := resp.ResponseMetaData.Error.Code
		v, ok := map[string]string{
			"InvalidAccessKey":    "AK 不存在（无效凭据）",
			"SignatureDoseNotMatch": "AK 存在但 SK 不匹配",
			"SignatureExpired":    "签名过期（本机时间偏差过大）",
		}[code]
		if !ok {
			v = code
		}
		out["verdict"] = v
		out["detail"] = clipStr(body, 300)
		return out
	}
	out["valid"] = true
	users := []string{}
	for _, u := range resp.Result.Data {
		users = append(users, u.UserName)
	}
	out["identity"] = map[string]any{"iam_users": users, "note": "AK 有效（IAM ListUsers 可访问）"}
	if enum {
		out["resources_note"] = "火山引擎资源枚举请配合控制台确认"
	}
	return out
}

// ---------- Azure 服务主体 ----------

func mcAzure(tenant, clientID, clientSecret string, enum bool, maxItems int) map[string]any {
	out := map[string]any{"provider": "azure"}
	if tenant == "" || clientID == "" || clientSecret == "" {
		out["error"] = "azure 需要 tenant_id + access_key(client_id) + secret_key(client_secret)"
		return out
	}
	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"scope":         {"https://management.azure.com/.default"},
	}.Encode()
	_, body, err := mcDo("POST", "https://login.microsoftonline.com/"+tenant+"/oauth2/v2.0/token",
		[][2]string{{"Content-Type", "application/x-www-form-urlencoded"}}, form)
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	_ = json.Unmarshal([]byte(body), &tok)
	if tok.AccessToken == "" {
		code := tok.Error
		v, ok := map[string]string{
			"invalid_client": "client_id/secret 不匹配（AADSTS700016=应用不存在，AADSTS7000215=secret 错误）",
			"unauthorized_client": "应用存在但未被授权",
		}[code]
		if !ok {
			v = code
		}
		if strings.Contains(tok.ErrorDesc, "AADSTS700016") {
			v = "应用（client_id）不存在"
		} else if strings.Contains(tok.ErrorDesc, "AADSTS7000215") {
			v = "应用存在但 client_secret 错误"
		} else if strings.Contains(tok.ErrorDesc, "AADSTS90002") || strings.Contains(tok.ErrorDesc, "AADSTS90094") {
			v = "tenant 不存在或未授权该租户"
		}
		out["verdict"] = v
		out["detail"] = clipStr(tok.ErrorDesc, 300)
		return out
	}
	out["valid"] = true
	out["identity"] = map[string]any{"client_id": clientID, "tenant_id": tenant, "note": "token 获取成功"}
	if enum {
		st2, b2, err2 := mcDo("GET", "https://management.azure.com/subscriptions?api-version=2020-01-01",
			[][2]string{{"Authorization", "Bearer " + tok.AccessToken}}, "")
		if err2 == nil && st2 == 200 {
			var subs struct {
				Value []struct {
					SubscriptionID string `json:"subscriptionId"`
					DisplayName    string `json:"displayName"`
				} `json:"value"`
			}
			if json.Unmarshal([]byte(b2), &subs) == nil && len(subs.Value) > maxItems {
				subs.Value = subs.Value[:maxItems]
			}
			if json.Unmarshal([]byte(b2), &subs) == nil {
				sl := []map[string]any{}
				for _, s := range subs.Value {
					sl = append(sl, map[string]any{"id": s.SubscriptionID, "name": s.DisplayName})
				}
				out["resources"] = map[string]any{"subscriptions": sl}
			}
		}
	}
	return out
}

// ---------- GCP 服务账号 JWT ----------

func mcGCP(keyJSON string, enum bool, maxItems int) map[string]any {
	out := map[string]any{"provider": "gcp"}
	var key struct {
		PrivateKey  string `json:"private_key"`
		ClientEmail string `json:"client_email"`
		TokenURI    string `json:"token_uri"`
		ProjectID   string `json:"project_id"`
	}
	if err := json.Unmarshal([]byte(keyJSON), &key); err != nil || key.PrivateKey == "" {
		out["error"] = "gcp 需要服务账号 JSON 全文（含 private_key / client_email）"
		return out
	}
	if key.TokenURI == "" {
		key.TokenURI = "https://oauth2.googleapis.com/token"
	}
	block, _ := pem.Decode([]byte(key.PrivateKey))
	if block == nil {
		out["error"] = "private_key PEM 解析失败"
		return out
	}
	priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		priv2, e2 := x509.ParsePKCS1PrivateKey(block.Bytes)
		if e2 != nil {
			out["error"] = "private_key 解析失败（非 PKCS8/PKCS1）"
			return out
		}
		priv = priv2
	}
	rsaKey, _ := priv.(*rsa.PrivateKey)
	if rsaKey == nil {
		out["error"] = "private_key 不是 RSA 密钥"
		return out
	}
	now := time.Now()
	b64 := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	header := b64([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, _ := json.Marshal(map[string]any{
		"iss":   key.ClientEmail,
		"scope": "https://www.googleapis.com/auth/cloud-platform",
		"aud":   key.TokenURI,
		"iat":   now.Unix(),
		"exp":   now.Add(3600 * time.Second).Unix(),
	})
	signingInput := header + "." + b64(claims)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		out["error"] = "JWT 签名失败: " + err.Error()
		return out
	}
	assertion := signingInput + "." + b64(sig)
	form := url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {assertion},
	}.Encode()
	_, body, err := mcDo("POST", key.TokenURI,
		[][2]string{{"Content-Type", "application/x-www-form-urlencoded"}}, form)
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	_ = json.Unmarshal([]byte(body), &tok)
	if tok.AccessToken == "" {
		v := tok.Error
		if strings.Contains(tok.ErrorDesc, "invalid_grant") || tok.Error == "invalid_grant" {
			v = "密钥无效/已被吊销/时钟偏差"
		}
		out["verdict"] = v
		out["detail"] = clipStr(tok.ErrorDesc, 300)
		return out
	}
	out["valid"] = true
	out["identity"] = map[string]any{"client_email": key.ClientEmail, "project_id": key.ProjectID}
	if enum {
		st2, b2, err2 := mcDo("GET", "https://cloudresourcemanager.googleapis.com/v1/projects",
			[][2]string{{"Authorization", "Bearer " + tok.AccessToken}}, "")
		if err2 == nil && st2 == 200 {
			var prj struct {
				Projects []struct {
					ProjectID string `json:"projectId"`
					Name      string `json:"name"`
				} `json:"projects"`
			}
			if json.Unmarshal([]byte(b2), &prj) == nil && len(prj.Projects) > maxItems {
				prj.Projects = prj.Projects[:maxItems]
			}
			if json.Unmarshal([]byte(b2), &prj) == nil {
				pl := []map[string]any{}
				for _, p := range prj.Projects {
					pl = append(pl, map[string]any{"id": p.ProjectID, "name": p.Name})
				}
				out["resources"] = map[string]any{"projects": pl}
			}
		}
	}
	return out
}

// ---------- 工具注册 ----------

func multiCloudAKTool() actool.CoreTool {
	return writeTool("multicloud_ak_check",
		"多云 AK/SK 有效性验证 + 资源枚举（纯 API 只读）：tencent（TC3 签名，STS+CVM）/ aws（SigV4，STS+S3）"+
			"/ huawei（SDK-HMAC-SHA256，凭据列表+ECS）/ volcengine（HMAC-SHA256，IAM 用户）"+
			"/ azure（服务主体 client_credentials，可枚举订阅）/ gcp（服务账号 JSON→JWT RS256，可枚举项目）。"+
			"阿里云请用 aliyun_ak_check。各家 AK 前缀速查：阿里 LTAI·腾讯 AKID·AWS AKIA/ASIA；华为/火山/百度无固定前缀。"+
			"凭据仅在授权任务内取得；结果只报身份标识与资源名。",
		obj(map[string]any{
			"provider": map[string]any{"type": "string", "description": "云厂商：tencent | aws | huawei | volcengine | azure | gcp", "enum": []string{"tencent", "aws", "huawei", "volcengine", "azure", "gcp"}},
			"access_key":  str("AK（必填）。azure 填 client_id"),
			"secret_key":  str("SK（必填，gcp 可空）。azure 填 client_secret"),
			"region":      str("区域：腾讯 ap-guangzhou / AWS us-east-1 / 华为 cn-north-4 / 火山 cn-beijing"),
			"project_id":  str("华为云项目 ID（check_resources=true 时必填）"),
			"tenant_id":   str("Azure 租户 ID（azure 必填）"),
			"gcp_key_json": str("GCP 服务账号 JSON 全文（gcp 必填，含 private_key/client_email）"),
			"check_resources": map[string]any{"type": "boolean", "description": "验证成功后枚举资源（默认 false）"},
			"max_items":   intp("资源返回上限，默认 20"),
		}, "provider", "access_key", "secret_key"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Provider       string `json:"provider"`
				AccessKey      string `json:"access_key"`
				SecretKey      string `json:"secret_key"`
				Region         string `json:"region"`
				ProjectID      string `json:"project_id"`
				TenantID       string `json:"tenant_id"`
				GcpKeyJSON     string `json:"gcp_key_json"`
				CheckResources bool   `json:"check_resources"`
				MaxItems       int    `json:"max_items"`
			}
			_ = json.Unmarshal(in, &a)
			ak := strings.TrimSpace(a.AccessKey)
			sk := strings.TrimSpace(a.SecretKey)
			if a.MaxItems <= 0 {
				a.MaxItems = 20
			}
			provider := strings.ToLower(strings.TrimSpace(a.Provider))
			var out map[string]any
			switch provider {
			case "tencent":
				if ak == "" || sk == "" {
					return actool.Errorf("tencent 需要 access_key + secret_key"), nil
				}
				out = mcTencent(ak, sk, a.Region, a.CheckResources, a.MaxItems)
			case "aws":
				if ak == "" || sk == "" {
					return actool.Errorf("aws 需要 access_key + secret_key"), nil
				}
				out = mcAWS(ak, sk, a.Region, a.CheckResources, a.MaxItems)
			case "huawei":
				if ak == "" || sk == "" {
					return actool.Errorf("huawei 需要 access_key + secret_key"), nil
				}
				out = mcHuawei(ak, sk, a.Region, a.ProjectID, a.CheckResources, a.MaxItems)
			case "volcengine":
				if ak == "" || sk == "" {
					return actool.Errorf("volcengine 需要 access_key + secret_key"), nil
				}
				out = mcVolc(ak, sk, a.Region, a.CheckResources, a.MaxItems)
			case "azure":
				out = mcAzure(strings.TrimSpace(a.TenantID), ak, sk, a.CheckResources, a.MaxItems)
			case "gcp":
				if strings.TrimSpace(a.GcpKeyJSON) == "" {
					return actool.Errorf("gcp 需要 gcp_key_json（服务账号 JSON 全文）"), nil
				}
				out = mcGCP(a.GcpKeyJSON, a.CheckResources, a.MaxItems)
			default:
				return actool.Errorf("未知 provider："+provider+"（支持 tencent/aws/huawei/volcengine/azure/gcp）"), nil
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}
