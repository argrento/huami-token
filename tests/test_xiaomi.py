import json
from unittest.mock import MagicMock, patch

import pytest
from requests.cookies import RequestsCookieJar

from huami_token.constants import XIAOMI_URLS
from huami_token.errors import AuthenticationError
from huami_token.xiaomi import (
    XiaomiSession,
    _cookie,
    _generate_device_id,
    _parse_xiaomi_json,
)


class TestParseXiaomiJson:
    def test_strips_prefix(self) -> None:
        text = '&&&START&&&{"code":0,"ssecurity":"abc"}'
        result = _parse_xiaomi_json(text)
        assert result == {"code": 0, "ssecurity": "abc"}

    def test_no_prefix(self) -> None:
        text = '{"code":0,"result":"ok"}'
        result = _parse_xiaomi_json(text)
        assert result == {"code": 0, "result": "ok"}

    def test_invalid_json(self) -> None:
        with pytest.raises(Exception):
            _parse_xiaomi_json("&&&START&&&not json")


class TestGenerateDeviceId:
    def test_format(self) -> None:
        device_id = _generate_device_id("test@example.com")
        assert device_id.startswith("an_")
        assert len(device_id) == 3 + 32  # "an_" + 32 hex chars

    def test_deterministic(self) -> None:
        assert _generate_device_id("user@x.com") == _generate_device_id("user@x.com")

    def test_different_seeds(self) -> None:
        assert _generate_device_id("a@b.com") != _generate_device_id("c@d.com")


def _make_service_login_response(
    sign: str = "test_sign", qs: str = "test_qs", callback: str = "https://cb.example.com"
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = 200
    resp.text = (
        f'{{"_sign":"{sign}","qs":"{qs}","callback":"{callback}","sid":"miothealth"}}'
    )
    return resp


def _make_service_login_response_with_prefix() -> MagicMock:
    resp = MagicMock()
    resp.status_code = 200
    resp.text = '&&&START&&&{"_sign":"s","qs":"q","callback":"https://cb.example.com"}'
    return resp


def _make_auth_response(
    ssecurity: str = "YrTdzxpoL2f5MVGlER9E8w==",
    nonce: int = 123456,
    location: str = "https://account.xiaomi.com/sts?ticket=ST-abc",
    user_id: int = 9876543,
    c_user_id: str = "encryptedUserId",
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = 200
    resp.text = (
        f'{{"code":0,"ssecurity":"{ssecurity}","nonce":{nonce},'
        f'"location":"{location}","userId":{user_id},'
        f'"cUserId":"{c_user_id}","passToken":"pt_abc"}}'
    )
    return resp


def _make_auth_failure_response() -> MagicMock:
    resp = MagicMock()
    resp.status_code = 200
    resp.text = '&&&START&&&{"code":70016,"description":"Invalid credentials"}'
    return resp


def _make_service_token_response(service_token: str = "svc_token_xyz") -> MagicMock:
    resp = MagicMock()
    resp.status_code = 200
    resp.cookies = {"serviceToken": service_token}
    return resp


class TestXiaomiSessionLogin:
    @patch("huami_token.xiaomi.requests.get")
    @patch("huami_token.xiaomi.requests.post")
    def test_login_success(self, mock_post: MagicMock, mock_get: MagicMock) -> None:
        # Step 1: GET serviceLogin, Step 3: GET location
        mock_get.side_effect = [
            _make_service_login_response(),
            _make_service_token_response(),
        ]
        # Step 2: POST serviceLoginAuth2
        mock_post.return_value = _make_auth_response()

        session = XiaomiSession(username="test@test.com", password="pass123")
        session.login()

        assert session.ssecurity == "YrTdzxpoL2f5MVGlER9E8w=="
        assert session.service_token == "svc_token_xyz"
        assert session.user_id == "9876543"
        assert session.c_user_id == "encryptedUserId"

    @patch("huami_token.xiaomi.requests.get")
    @patch("huami_token.xiaomi.requests.post")
    def test_login_with_prefix_response(
        self, mock_post: MagicMock, mock_get: MagicMock
    ) -> None:
        mock_get.side_effect = [
            _make_service_login_response_with_prefix(),
            _make_service_token_response(),
        ]
        mock_post.return_value = _make_auth_response()

        session = XiaomiSession(username="test@test.com", password="pass123")
        session.login()

        assert session.ssecurity == "YrTdzxpoL2f5MVGlER9E8w=="

    @patch("huami_token.xiaomi.requests.get")
    def test_login_page_http_error(self, mock_get: MagicMock) -> None:
        resp = MagicMock()
        resp.status_code = 500
        mock_get.return_value = resp

        session = XiaomiSession(username="test@test.com", password="pass")
        with pytest.raises(AuthenticationError, match="serviceLogin request failed"):
            session.login()

    @patch("huami_token.xiaomi.requests.get")
    def test_login_page_missing_params(self, mock_get: MagicMock) -> None:
        resp = MagicMock()
        resp.status_code = 200
        resp.text = '{"sid":"miothealth"}'
        mock_get.return_value = resp

        session = XiaomiSession(username="test@test.com", password="pass")
        with pytest.raises(AuthenticationError, match="Missing _sign/qs/callback"):
            session.login()

    @patch("huami_token.xiaomi.requests.get")
    @patch("huami_token.xiaomi.requests.post")
    def test_auth_invalid_credentials(
        self, mock_post: MagicMock, mock_get: MagicMock
    ) -> None:
        mock_get.return_value = _make_service_login_response()
        mock_post.return_value = _make_auth_failure_response()

        session = XiaomiSession(username="test@test.com", password="wrong")
        with pytest.raises(AuthenticationError, match="Authentication failed"):
            session.login()

    @patch("huami_token.xiaomi.requests.get")
    @patch("huami_token.xiaomi.requests.post")
    def test_no_service_token_in_cookies(
        self, mock_post: MagicMock, mock_get: MagicMock
    ) -> None:
        mock_get.side_effect = [
            _make_service_login_response(),
            # Step 3 redirect response without serviceToken (allow_redirects=False)
            MagicMock(status_code=302, cookies={}),
            # Step 3 follow-up response also without serviceToken
            MagicMock(status_code=200, cookies={}),
        ]
        mock_post.return_value = _make_auth_response()

        session = XiaomiSession(username="test@test.com", password="pass")
        with pytest.raises(AuthenticationError, match="serviceToken not found"):
            session.login()


class TestXiaomiSessionProperties:
    def test_ssecurity_before_login(self) -> None:
        session = XiaomiSession(username="test@test.com", password="pass")
        with pytest.raises(AuthenticationError, match="ssecurity"):
            _ = session.ssecurity

    def test_service_token_before_login(self) -> None:
        session = XiaomiSession(username="test@test.com", password="pass")
        with pytest.raises(AuthenticationError, match="service_token"):
            _ = session.service_token

    def test_user_id_before_login(self) -> None:
        session = XiaomiSession(username="test@test.com", password="pass")
        with pytest.raises(AuthenticationError, match="user_id"):
            _ = session.user_id

    def test_c_user_id_before_login(self) -> None:
        session = XiaomiSession(username="test@test.com", password="pass")
        with pytest.raises(AuthenticationError, match="c_user_id"):
            _ = session.c_user_id


_NOTIFICATION_URL = (
    "https://account.xiaomi.com/fe/service/identity/authStart"
    "?sid=miothealth&context=CTX123&_locale=en_US"
)
_RESULT_CHECK_URL = "https://account.xiaomi.com/identity/result/check?sid=miothealth&context=CTX123"
_END_URL = "https://account.xiaomi.com/pass/serviceLoginAuth2/end?context=CTX123"
_STS_URL = "https://sts-hlth.io.mi.com/healthapp/sts?d=wb_x&p_idc=Europe"


def _make_verification_required_response(
    captcha_url: str | None = None, notification_url: str | None = _NOTIFICATION_URL
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = 200
    body: dict[str, object] = {
        "code": 0,
        "securityStatus": 16,
        "location": "",
        "captchaUrl": captcha_url,
        "description": "成功",
    }
    if notification_url:
        body["notificationUrl"] = notification_url
    resp.text = "&&&START&&&" + json.dumps(body)
    return resp


class _FakeResponse:
    def __init__(
        self, status_code: int = 200, text: str = "", headers: dict[str, str] | None = None
    ) -> None:
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}


class _FakeHttp:
    """Stands in for requests.Session in the verification flow.

    Each route maps a URL prefix to a list of responses returned in order; a
    route may also set cookies, as Xiaomi's servers do.
    """

    def __init__(self) -> None:
        self.cookies = RequestsCookieJar()
        self.headers: dict[str, str] = {}
        self.calls: list[tuple[str, str, dict[str, object]]] = []
        self.routes: dict[str, list[_FakeResponse]] = {
            "https://account.xiaomi.com/fe/service/identity/authStart": [_FakeResponse()],
            "https://account.xiaomi.com/identity/list": [_FakeResponse()],
            "https://account.xiaomi.com/identity/auth/sendEmailTicket": [
                _FakeResponse(text='&&&START&&&{"code":0}')
            ],
            "https://account.xiaomi.com/identity/auth/verifyEmail": [
                _FakeResponse(text=json.dumps({"code": 0, "location": _RESULT_CHECK_URL}))
            ],
            "https://account.xiaomi.com/identity/result/check": [
                _FakeResponse(302, headers={"Location": _END_URL})
            ],
            "https://account.xiaomi.com/pass/serviceLoginAuth2/end": [
                _FakeResponse(
                    302,
                    headers={
                        "Location": _STS_URL,
                        "extension-pragma": '{"ssecurity":"c3NlY3VyaXR5","psecurity":"x"}',
                    },
                )
            ],
            "https://sts-hlth.io.mi.com/healthapp/sts": [_FakeResponse(text="ok")],
        }

    def get(self, url: str, **kwargs: object) -> _FakeResponse:
        return self._dispatch("GET", url, kwargs)

    def post(self, url: str, **kwargs: object) -> _FakeResponse:
        return self._dispatch("POST", url, kwargs)

    def _dispatch(self, method: str, url: str, kwargs: dict[str, object]) -> _FakeResponse:
        self.calls.append((method, url, kwargs))
        if url.startswith("https://account.xiaomi.com/fe/service/identity/authStart"):
            self.cookies.set("ick", "ick_value", domain=".account.xiaomi.com")
        if url.startswith("https://sts-hlth.io.mi.com/"):
            # Xiaomi sets these on several domains; a plain jar.get() would raise
            for domain in (".sts-hlth.io.mi.com", ".io.mi.com"):
                self.cookies.set("serviceToken", "svc_2fa", domain=domain)
            self.cookies.set("cUserId", "cuid_2fa", domain=".io.mi.com")
            self.cookies.set("userId", "5550001", domain=".io.mi.com")
        for prefix, responses in self.routes.items():
            if url.startswith(prefix):
                return responses.pop(0) if len(responses) > 1 else responses[0]
        raise AssertionError(f"unexpected {method} {url}")

    def urls(self) -> list[str]:
        return [url for _, url, _ in self.calls]


class TestXiaomiTwoStepVerification:
    @patch("huami_token.xiaomi.requests.Session")
    @patch("huami_token.xiaomi.requests.get")
    @patch("huami_token.xiaomi.requests.post")
    def test_email_verification_success(
        self, mock_post: MagicMock, mock_get: MagicMock, mock_session: MagicMock
    ) -> None:
        mock_get.return_value = _make_service_login_response()
        mock_post.return_value = _make_verification_required_response()
        http = _FakeHttp()
        mock_session.return_value = http
        code_provider = MagicMock(return_value=" 123456 ")

        session = XiaomiSession("test@test.com", "pass", code_provider=code_provider)
        session.login()

        code_provider.assert_called_once()
        assert session.ssecurity == "c3NlY3VyaXR5"
        assert session.service_token == "svc_2fa"
        assert session.c_user_id == "cuid_2fa"
        assert session.user_id == "5550001"
        # The regular serviceToken step (requests.get on location) is skipped
        assert mock_get.call_count == 1

        verify = next(c for c in http.calls if "verifyEmail" in c[1])
        assert verify[2]["data"]["ticket"] == "123456"  # type: ignore[index]
        assert verify[2]["data"]["ick"] == "ick_value"  # type: ignore[index]
        assert verify[2]["params"]["context"] == "CTX123"  # type: ignore[index]
        assert http.urls()[-1] == _STS_URL

    @patch("huami_token.xiaomi.requests.Session")
    @patch("huami_token.xiaomi.requests.get")
    @patch("huami_token.xiaomi.requests.post")
    def test_interstitial_page_before_redirect(
        self, mock_post: MagicMock, mock_get: MagicMock, mock_session: MagicMock
    ) -> None:
        mock_get.return_value = _make_service_login_response()
        mock_post.return_value = _make_verification_required_response()
        http = _FakeHttp()
        end_route = http.routes["https://account.xiaomi.com/pass/serviceLoginAuth2/end"]
        end_route.insert(0, _FakeResponse(200, text="<html>Xiaomi Account - Tips</html>"))
        mock_session.return_value = http

        session = XiaomiSession("test@test.com", "pass", code_provider=lambda: "123456")
        session.login()

        assert session.ssecurity == "c3NlY3VyaXR5"
        assert sum("serviceLoginAuth2/end" in url for url in http.urls()) == 2

    @patch("huami_token.xiaomi.requests.Session")
    @patch("huami_token.xiaomi.requests.get")
    @patch("huami_token.xiaomi.requests.post")
    def test_finish_url_from_result_check_fallback(
        self, mock_post: MagicMock, mock_get: MagicMock, mock_session: MagicMock
    ) -> None:
        mock_get.return_value = _make_service_login_response()
        mock_post.return_value = _make_verification_required_response()
        http = _FakeHttp()
        http.routes["https://account.xiaomi.com/identity/auth/verifyEmail"] = [
            _FakeResponse(text="")
        ]
        mock_session.return_value = http

        session = XiaomiSession("test@test.com", "pass", code_provider=lambda: "123456")
        session.login()

        assert session.service_token == "svc_2fa"
        assert any(url == XIAOMI_URLS.IDENTITY_RESULT_CHECK.value for url in http.urls())

    @patch("huami_token.xiaomi.requests.Session")
    @patch("huami_token.xiaomi.requests.get")
    @patch("huami_token.xiaomi.requests.post")
    def test_send_rate_limited(
        self, mock_post: MagicMock, mock_get: MagicMock, mock_session: MagicMock
    ) -> None:
        mock_get.return_value = _make_service_login_response()
        mock_post.return_value = _make_verification_required_response()
        http = _FakeHttp()
        http.routes["https://account.xiaomi.com/identity/auth/sendEmailTicket"] = [
            _FakeResponse(text='{"code":70022,"desc":"发送验证码失败"}')
        ]
        mock_session.return_value = http
        code_provider = MagicMock(return_value="123456")

        session = XiaomiSession("test@test.com", "pass", code_provider=code_provider)
        with pytest.raises(AuthenticationError, match="too many codes") as exc:
            session.login()

        assert exc.value.code == "verification-send-failed"
        code_provider.assert_not_called()

    @patch("huami_token.xiaomi.requests.Session")
    @patch("huami_token.xiaomi.requests.get")
    @patch("huami_token.xiaomi.requests.post")
    def test_wrong_code(
        self, mock_post: MagicMock, mock_get: MagicMock, mock_session: MagicMock
    ) -> None:
        mock_get.return_value = _make_service_login_response()
        mock_post.return_value = _make_verification_required_response()
        http = _FakeHttp()
        http.routes["https://account.xiaomi.com/identity/auth/verifyEmail"] = [
            _FakeResponse(text='{"code":70014,"desc":"验证码错误"}')
        ]
        mock_session.return_value = http

        session = XiaomiSession("test@test.com", "pass", code_provider=lambda: "000000")
        with pytest.raises(AuthenticationError, match="Verification code rejected") as exc:
            session.login()

        assert exc.value.code == "verification-failed"
        with pytest.raises(AuthenticationError):
            _ = session.service_token

    @patch("huami_token.xiaomi.requests.Session")
    @patch("huami_token.xiaomi.requests.get")
    @patch("huami_token.xiaomi.requests.post")
    def test_missing_ssecurity_after_verification(
        self, mock_post: MagicMock, mock_get: MagicMock, mock_session: MagicMock
    ) -> None:
        mock_get.return_value = _make_service_login_response()
        mock_post.return_value = _make_verification_required_response()
        http = _FakeHttp()
        http.routes["https://account.xiaomi.com/pass/serviceLoginAuth2/end"] = [
            _FakeResponse(302, headers={"Location": _STS_URL})
        ]
        mock_session.return_value = http

        session = XiaomiSession("test@test.com", "pass", code_provider=lambda: "123456")
        with pytest.raises(AuthenticationError, match="No ssecurity") as exc:
            session.login()

        assert exc.value.code == "verification-incomplete"

    @patch("huami_token.xiaomi.requests.Session")
    @patch("huami_token.xiaomi.requests.get")
    @patch("huami_token.xiaomi.requests.post")
    def test_no_code_provider(
        self, mock_post: MagicMock, mock_get: MagicMock, mock_session: MagicMock
    ) -> None:
        mock_get.return_value = _make_service_login_response()
        mock_post.return_value = _make_verification_required_response()

        session = XiaomiSession("test@test.com", "pass")
        with pytest.raises(AuthenticationError, match="two-step verification") as exc:
            session.login()

        assert exc.value.code == "verification-required"
        mock_session.assert_not_called()

    @patch("huami_token.xiaomi.requests.get")
    @patch("huami_token.xiaomi.requests.post")
    def test_captcha_required(self, mock_post: MagicMock, mock_get: MagicMock) -> None:
        mock_get.return_value = _make_service_login_response()
        mock_post.return_value = _make_verification_required_response(
            captcha_url="/pass/getCode?icodeType=login"
        )

        session = XiaomiSession("test@test.com", "pass", code_provider=lambda: "123456")
        with pytest.raises(AuthenticationError, match="captcha") as exc:
            session.login()

        assert exc.value.code == "captcha-required"

    @patch("huami_token.xiaomi.requests.get")
    @patch("huami_token.xiaomi.requests.post")
    def test_missing_auth_data_reports_security_status(
        self, mock_post: MagicMock, mock_get: MagicMock
    ) -> None:
        mock_get.return_value = _make_service_login_response()
        mock_post.return_value = _make_verification_required_response(notification_url=None)

        session = XiaomiSession("test@test.com", "pass")
        with pytest.raises(AuthenticationError, match="securityStatus=16"):
            session.login()


class TestCookieLookup:
    def test_duplicate_cookie_across_domains(self) -> None:
        jar = RequestsCookieJar()
        jar.set("serviceToken", "a", domain=".sts.io.mi.com")
        jar.set("serviceToken", "a", domain=".io.mi.com")
        assert _cookie(jar, "serviceToken") == "a"

    def test_missing_cookie(self) -> None:
        assert _cookie(RequestsCookieJar(), "serviceToken") is None
