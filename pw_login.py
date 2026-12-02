import logging
import os
import sys
import time
import urllib.parse
import urllib.request

from selenium import webdriver
from selenium.common.exceptions import TimeoutException, WebDriverException
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.edge.options import Options as EdgeOptions
from selenium.webdriver.edge.service import Service as EdgeService
from selenium.webdriver.support.ui import Select, WebDriverWait


PORTAL_HOME_URL = "http://10.4.66.2/"
USERNAME = os.getenv("CAMPUS_NET_USERNAME", "").strip()
PASSWORD_FALLBACK = ""
OPERATOR_TEXT = "中国移动"
OPERATOR_VALUE_HINT = "cmcc"
HEADLESS = False
POST_LOGIN_WAIT_MS = 6000
POST_LOGIN_WAIT_SECONDS = POST_LOGIN_WAIT_MS / 1000
EDGE_DRIVER_PATH = os.getenv("EDGE_DRIVER_PATH", "msedgedriver.exe")


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)


def get_password() -> str:
    return os.getenv("CAMPUS_NET_PASSWORD", "").strip()


def http_get_text(url: str, timeout: int = 8):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        text = resp.read().decode("utf-8", errors="ignore")
        return getattr(resp, "status", None), resp.geturl(), text


def strict_external_net_ok() -> bool:
    tests = [
        ("http://www.msftconnecttest.com/connecttest.txt", "msftconnecttest.com", "Microsoft Connect Test", 200),
        ("http://detectportal.firefox.com/canonical.html", "detectportal.firefox.com", "success", 200),
        ("http://clients3.google.com/generate_204", "clients3.google.com", None, 204),
    ]

    passed = 0

    for url, expected_host, expected_text, expected_status in tests:
        try:
            status, final_url, text = http_get_text(url, timeout=8)
            host = (urllib.parse.urlparse(final_url).netloc or "").lower()

            if "10.4.66.2" in host:
                continue
            if expected_host not in host:
                continue
            if status != expected_status:
                continue
            if expected_text is not None and expected_text.lower() not in text.lower():
                continue

            passed += 1
        except Exception:
            continue

    return passed >= 2


def first_interactable_element(driver, candidates, wait_seconds=10):
    """
    只返回可见、可用、非 readonly 的元素，避免误选隐藏 input / 只读 input。
    """
    end_time = time.time() + wait_seconds

    while time.time() < end_time:
        for by, value in candidates:
            try:
                elements = driver.find_elements(by, value)
            except Exception:
                continue

            for el in elements:
                try:
                    if not el.is_displayed():
                        continue
                    if not el.is_enabled():
                        continue

                    readonly = (el.get_attribute("readonly") or "").lower()
                    disabled = (el.get_attribute("disabled") or "").lower()
                    input_type = (el.get_attribute("type") or "").lower()

                    if readonly in ("true", "readonly"):
                        continue
                    if disabled in ("true", "disabled"):
                        continue
                    if input_type in ("hidden", "submit", "button", "checkbox", "radio"):
                        continue

                    return el
                except Exception:
                    continue

        time.sleep(0.2)

    return None


def set_text_robust(driver, element, text):
    """
    先走原生 clear/send_keys；失败时退回 JS 赋值并触发 input/change。
    """
    try:
        driver.execute_script("arguments[0].scrollIntoView({block:'center'});", element)
    except Exception:
        pass

    try:
        element.click()
    except Exception:
        pass

    try:
        element.clear()
        element.send_keys(text)
        return True
    except Exception:
        pass

    try:
        driver.execute_script(
            """
            const el = arguments[0];
            const value = arguments[1];
            el.focus();
            try { el.removeAttribute('readonly'); } catch(e) {}
            el.value = value;
            el.dispatchEvent(new Event('input', { bubbles: true }));
            el.dispatchEvent(new Event('change', { bubbles: true }));
            """,
            element,
            text,
        )
        return True
    except Exception:
        return False


def try_select_operator(driver) -> bool:
    try:
        selects = driver.find_elements(By.TAG_NAME, "select")
        for sel_el in selects:
            try:
                if not sel_el.is_displayed() or not sel_el.is_enabled():
                    continue
                html = sel_el.get_attribute("innerHTML") or ""
                if OPERATOR_TEXT in html or OPERATOR_VALUE_HINT.lower() in html.lower():
                    sel = Select(sel_el)
                    try:
                        sel.select_by_visible_text(OPERATOR_TEXT)
                        logger.info("已通过 select[visible text] 选择运营商。")
                        return True
                    except Exception:
                        pass
                    try:
                        sel.select_by_value(OPERATOR_VALUE_HINT)
                        logger.info("已通过 select[value] 选择运营商。")
                        return True
                    except Exception:
                        pass
            except Exception:
                continue
    except Exception:
        pass

    try:
        radios = driver.find_elements(By.CSS_SELECTOR, "input[type='radio'], input[type='checkbox']")
        for r in radios:
            try:
                if not r.is_displayed() or not r.is_enabled():
                    continue
                value = (r.get_attribute("value") or "").lower()
                if OPERATOR_VALUE_HINT.lower() in value:
                    driver.execute_script("arguments[0].click();", r)
                    logger.info("已通过 radio/check 选择运营商。")
                    return True
            except Exception:
                continue
    except Exception:
        pass

    xpath_candidates = [
        f"//*[contains(text(), '{OPERATOR_TEXT}')]",
        "//*[contains(text(), '移动')]",
        f"//label[contains(., '{OPERATOR_TEXT}')]",
        "//label[contains(., '移动')]",
    ]

    for xp in xpath_candidates:
        try:
            els = driver.find_elements(By.XPATH, xp)
            for el in els:
                if el.is_displayed():
                    driver.execute_script("arguments[0].click();", el)
                    logger.info("已通过文本点击选择运营商。")
                    return True
        except Exception:
            continue

    logger.warning("未明确找到运营商控件，继续尝试登录。")
    return False


def selenium_login() -> bool:
    logger.info("开始使用 Selenium + Edge 执行登录。")

    password = get_password()
    if not password:
        logger.error("未配置密码。")
        return False

    if not os.path.exists(EDGE_DRIVER_PATH):
        logger.error("未找到 EdgeDriver：%s", EDGE_DRIVER_PATH)
        return False

    options = EdgeOptions()
    if HEADLESS:
        options.add_argument("--headless=new")
    options.add_argument("--disable-gpu")
    options.add_argument("--no-first-run")
    options.add_argument("--no-default-browser-check")
    options.add_argument("--disable-popup-blocking")
    options.add_argument("--window-size=1280,900")

    driver = None
    try:
        service = EdgeService(executable_path=EDGE_DRIVER_PATH)
        driver = webdriver.Edge(service=service, options=options)
        driver.set_page_load_timeout(20)
        wait = WebDriverWait(driver, 12)

        driver.get(PORTAL_HOME_URL)

        wait.until(lambda d: d.execute_script("return document.readyState") in ("interactive", "complete"))
        time.sleep(1.5)

        user_candidates = [
            (By.NAME, "user_account"),
            (By.NAME, "username"),
            (By.NAME, "user"),
            (By.CSS_SELECTOR, "input[id*='user']"),
            (By.CSS_SELECTOR, "input[placeholder*='账号']"),
            (By.CSS_SELECTOR, "input[placeholder*='学号']"),
            (By.CSS_SELECTOR, "input[type='text']"),
        ]

        pwd_candidates = [
            (By.NAME, "user_password"),
            (By.NAME, "password"),
            (By.CSS_SELECTOR, "input[id*='pass']"),
            (By.CSS_SELECTOR, "input[type='password']"),
        ]

        btn_candidates = [
            (By.XPATH, "//button[contains(., '登录')]"),
            (By.XPATH, "//a[contains(., '登录')]"),
            (By.CSS_SELECTOR, "input[type='submit']"),
            (By.CSS_SELECTOR, "button[type='submit']"),
            (By.CSS_SELECTOR, ".login-btn"),
            (By.CSS_SELECTOR, ".btn-login"),
            (By.CSS_SELECTOR, "#loginButton"),
            (By.CSS_SELECTOR, "#loginBtn"),
        ]

        user_el = first_interactable_element(driver, user_candidates, wait_seconds=10)
        pwd_el = first_interactable_element(driver, pwd_candidates, wait_seconds=10)

        if user_el is None or pwd_el is None:
            logger.error("没有找到可交互的账号框或密码框。")
            return False

        if not set_text_robust(driver, user_el, USERNAME):
            logger.error("账号输入失败。")
            return False

        if not set_text_robust(driver, pwd_el, password):
            logger.error("密码输入失败。")
            return False

        logger.info("已填入账号和密码。")

        try:
            driver.execute_script("document.body.click();")
        except Exception:
            pass

        try_select_operator(driver)

        btn_el = first_interactable_element(driver, btn_candidates, wait_seconds=5)
        if btn_el is not None:
            try:
                wait.until(lambda d: btn_el.is_displayed() and btn_el.is_enabled())
            except Exception:
                pass

            try:
                btn_el.click()
            except Exception:
                driver.execute_script("arguments[0].click();", btn_el)

            logger.info("已点击登录按钮。")
        else:
            try:
                pwd_el.send_keys(Keys.ENTER)
                logger.info("未定位到明确登录按钮，已尝试回车提交。")
            except Exception:
                logger.error("没有找到可提交的登录按钮。")
                return False

        time.sleep(POST_LOGIN_WAIT_SECONDS)

        if strict_external_net_ok():
            logger.info("登录后外网恢复正常。")
            return True

        logger.warning("已执行页面登录动作，但外网仍未恢复。")
        return False

    except TimeoutException as e:
        logger.error("页面等待超时：%s", e)
        return False
    except WebDriverException as e:
        logger.error("Selenium/Edge 启动或登录异常：%s", e)
        return False
    except Exception as e:
        logger.error("浏览器自动登录异常：%s", e)
        return False
    finally:
        if driver is not None:
            try:
                driver.quit()
            except Exception:
                pass


def main():
    return 0 if selenium_login() else 1


if __name__ == "__main__":
    sys.exit(main())
