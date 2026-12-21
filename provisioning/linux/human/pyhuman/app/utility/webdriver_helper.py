from selenium import webdriver
from webdriver_manager.chrome import ChromeDriverManager
from selenium.webdriver.chrome.service import Service as ChromeService

from .base_driver import BaseDriverHelper

DRIVER_NAME = 'ChromeWebDriver'

class WebDriverHelper(BaseDriverHelper):

    options = webdriver.ChromeOptions()
    # range patch (vendored): run on a headless server. --headless=new avoids needing an X
    # display; --no-sandbox + --disable-dev-shm-usage are required for Chrome on the EC2 host
    # (no user namespaces / small /dev/shm). See VENDORED.md.
    options.add_argument("--headless=new")
    options.add_argument("--no-sandbox")
    options.add_argument("--disable-dev-shm-usage")
    options.add_argument("--disable-gpu")
    options.add_argument('--ignore-certificate-errors')
    options.add_argument("start-maximized")
    options.add_argument("disable-infobars")

    def __init__(self):
        super().__init__(name=DRIVER_NAME)
        self._driver_path = ChromeDriverManager().install()
        self._driver = webdriver.Chrome(service=ChromeService(ChromeDriverManager().install()), options=self.options)

    @property
    def driver(self):
        return self._driver
    
    def cleanup(self):
        self._driver.quit()

    """ PRIVATE """

    def check_valid_driver_connection(self):
        try:
            driver = webdriver.Chrome(self._driver_path)
            driver.quit()
            return True
        except Exception as e:
            print('Could not load ChromeDriver: %s'.format(e))
            return False
