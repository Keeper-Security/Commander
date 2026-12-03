#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2022 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#

import base64
import hashlib
import re
import requests
import os
import json
import logging
import warnings
import ssl
import time
import sys

from typing import Union, Dict, NamedTuple, Optional, Tuple
from urllib.parse import urlparse

from urllib3.exceptions import InsecureRequestWarning

from .params import RestApiContext, INSECURE_SERVER_HOSTS
from .error import KeeperApiError, Error
from .proto import APIRequest_pb2 as proto
from . import crypto, utils
from cryptography.hazmat.primitives.asymmetric import rsa, ec

CLIENT_VERSION = 'c18.1.0'

SERVER_PUBLIC_KEYS = {
    1: crypto.load_rsa_public_key(utils.base64_url_decode(
        'MIIBCgKCAQEA9Z_CZzxiNUz8-npqI4V10-zW3AL7-M4UQDdd_17759Xzm0MOEfH' +
        'OOsOgZxxNK1DEsbyCTCE05fd3Hz1mn1uGjXvm5HnN2mL_3TOVxyLU6VwH9EDInn' +
        'j4DNMFifs69il3KlviT3llRgPCcjF4xrF8d4SR0_N3eqS1f9CBJPNEKEH-am5Xb' +
        '_FqAlOUoXkILF0UYxA_jNLoWBSq-1W58e4xDI0p0GuP0lN8f97HBtfB7ijbtF-V' +
        'xIXtxRy-4jA49zK-CQrGmWqIm5DzZcBvUtVGZ3UXd6LeMXMJOifvuCneGC2T2uB' +
        '6G2g5yD54-onmKIETyNX0LtpR1MsZmKLgru5ugwIDAQAB')),

    2: crypto.load_rsa_public_key(utils.base64_url_decode(
        'MIIBCgKCAQEAkOpym7xC3sSysw5DAidLoVF7JUgnvXejbieDWmEiD-DQOKxzfQq' +
        'YHoFfeeix__bx3wMW3I8cAc8zwZ1JO8hyB2ON732JE2Zp301GAUMnAK_rBhQWmY' +
        'KP_-uXSKeTJPiuaW9PVG0oRJ4MEdS-t1vIA4eDPhI1EexHaY3P2wHKoV8twcGvd' +
        'WUZB5gxEpMbx5CuvEXptnXEJlxKou3TZu9uwJIo0pgqVLUgRpW1RSRipgutpUsl' +
        'BnQ72Bdbsry0KKVTlcPsudAnnWUtsMJNgmyQbESPm-aVv-GzdVUFvWKpKkAxDpN' +
        'ArPMf0xt8VL2frw2LDe5_n9IMFogUiSYt156_mQIDAQAB')),

    3: crypto.load_rsa_public_key(utils.base64_url_decode(
        'MIIBCgKCAQEAyvxCWbLvtMRmq57oFg3mY4DWfkb1dir7b29E8UcwcKDcCsGTqoI' +
        'hubU2pO46TVUXmFgC4E-Zlxt-9F-YA-MY7i_5GrDvySwAy4nbDhRL6Z0kz-rqUi' +
        'rgm9WWsP9v-X_BwzARqq83HNBuzAjf3UHgYDsKmCCarVAzRplZdT3Q5rnNiYPYS' +
        'HzwfUhKEAyXk71UdtleD-bsMAmwnuYHLhDHiT279An_Ta93c9MTqa_Tq2Eirl_N' +
        'Xn1RdtbNohmMXldAH-C8uIh3Sz8erS4hZFSdUG1WlDsKpyRouNPQ3diorbO88wE' +
        'AgpHjXkOLj63d1fYJBFG0yfu73U80aEZehQkSawIDAQAB')),

    4: crypto.load_rsa_public_key(utils.base64_url_decode(
        'MIIBCgKCAQEA0TVoXLpgluaqw3P011zFPSIzWhUMBqXT-Ocjy8NKjJbdrbs53eR' +
        'FKk1waeB3hNn5JEKNVSNbUIe-MjacB9P34iCfKtdnrdDB8JXx0nIbIPzLtcJC4H' +
        'CYASpjX_TVXrU9BgeCE3NUtnIxjHDy8PCbJyAS_Pv299Q_wpLWnkkjq70ZJ2_fX' +
        '-ObbQaZHwsWKbRZ_5sD6rLfxNACTGI_jo9-vVug6AdNq96J7nUdYV1cG-INQwJJ' +
        'KMcAbKQcLrml8CMPc2mmf0KQ5MbS_KSbLXHUF-81AsZVHfQRSuigOStQKxgSGL5' +
        'osY4NrEcODbEXtkuDrKNMsZYhijKiUHBj9vvgKwIDAQAB')),

    5: crypto.load_rsa_public_key(utils.base64_url_decode(
        'MIIBCgKCAQEAueOWC26w-HlOLW7s88WeWkXpjxK4mkjqngIzwbjnsU9145R51Hv' +
        'sILvjXJNdAuueVDHj3OOtQjfUM6eMMLr-3kaPv68y4FNusvB49uKc5ETI0HtHmH' +
        'FSn9qAZvC7dQHSpYqC2TeCus-xKeUciQ5AmSfwpNtwzM6Oh2TO45zAqSA-QBSk_' +
        'uv9TJu0e1W1AlNmizQtHX6je-mvqZCVHkzGFSQWQ8DBL9dHjviI2mmWfL_egAVV' +
        'hBgTFXRHg5OmJbbPoHj217Yh-kHYA8IWEAHylboH6CVBdrNL4Na0fracQVTm-nO' +
        'WdM95dKk3fH-KJYk_SmwB47ndWACLLi5epLl9vwIDAQAB')),

    6: crypto.load_rsa_public_key(utils.base64_url_decode(
        'MIIBCgKCAQEA2PJRM7-4R97rHwY_zCkFA8B3llawb6gF7oAZCpxprl6KB5z2cqL' +
        'AvUfEOBtnr7RIturX04p3ThnwaFnAR7ADVZWBGOYuAyaLzGHDI5mvs8D-NewG9v' +
        'w8qRkTT7Mb8fuOHC6-_lTp9AF2OA2H4QYiT1vt43KbuD0Y2CCVrOTKzDMXG8msl' +
        '_JvAKt4axY9RGUtBbv0NmpkBCjLZri5AaTMgjLdu8XBXCqoLx7qZL-Bwiv4njw-' +
        'ZAI4jIszJTdGzMtoQ0zL7LBj_TDUBI4Qhf2bZTZlUSL3xeDWOKmd8Frksw3oKyJ' +
        '17oCQK-EGau6EaJRGyasBXl8uOEWmYYgqOWirNwIDAQAB')),

    7: crypto.load_ec_public_key(utils.base64_url_decode(
        'BK9w6TZFxE6nFNbMfIpULCup2a8xc6w2tUTABjxny7yFmxW0dAEojwC6j6zb5nTlmb1dAx8nwo3qF7RPYGmloRM')),

    8: crypto.load_ec_public_key(utils.base64_url_decode(
        'BKnhy0obglZJK-igwthNLdknoSXRrGB-mvFRzyb_L-DKKefWjYdFD2888qN1ROczz4n3keYSfKz9Koj90Z6w_tQ')),

    9: crypto.load_ec_public_key(utils.base64_url_decode(
        'BAsPQdCpLIGXdWNLdAwx-3J5lNqUtKbaOMV56hUj8VzxE2USLHuHHuKDeno0ymJt-acxWV1xPlBfNUShhRTR77g')),

    10: crypto.load_ec_public_key(utils.base64_url_decode(
        'BNYIh_Sv03nRZUUJveE8d2mxKLIDXv654UbshaItHrCJhd6cT7pdZ_XwbdyxAOCWMkBb9AZ4t1XRCsM8-wkEBRg')),

    11: crypto.load_ec_public_key(utils.base64_url_decode(
        'BA6uNfeYSvqagwu4TOY6wFK4JyU5C200vJna0lH4PJ-SzGVXej8l9dElyQ58_ljfPs5Rq6zVVXpdDe8A7Y3WRhk')),

    12: crypto.load_ec_public_key(utils.base64_url_decode(
        'BMjTIlXfohI8TDymsHxo0DqYysCy7yZGJ80WhgOBR4QUd6LBDA6-_318a-jCGW96zxXKMm8clDTKpE8w75KG-FY')),

    13: crypto.load_ec_public_key(utils.base64_url_decode(
        'BJBDU1P1H21IwIdT2brKkPqbQR0Zl0TIHf7Bz_OO9jaNgIwydMkxt4GpBmkYoprZ_DHUGOrno2faB7pmTR7HhuI')),

    14: crypto.load_ec_public_key(utils.base64_url_decode(
        'BJFF8j-dH7pDEw_U347w2CBM6xYM8Dk5fPPAktjib-opOqzvvbsER-WDHM4ONCSBf9O_obAHzCyygxmtpktDuiE')),

    15: crypto.load_ec_public_key(utils.base64_url_decode(
        'BDKyWBvLbyZ-jMueORl3JwJnnEpCiZdN7yUvT0vOyjwpPBCDf6zfL4RWzvSkhAAFnwOni_1tQSl8dfXHbXqXsQ8')),

    16: crypto.load_ec_public_key(utils.base64_url_decode(
        'BDXyZZnrl0tc2jdC5I61JjwkjK2kr7uet9tZjt8StTiJTAQQmnVOYBgbtP08PWDbecxnHghx3kJ8QXq1XE68y8c')),

    17: crypto.load_ec_public_key(utils.base64_url_decode(
        'BFX68cb97m9_sweGdOVavFM3j5ot6gveg6xT4BtGahfGhKib-zdZyO9pwvv1cBda9ahkSzo1BQ4NVXp9qRyqVGU')),

    18: crypto.load_ec_public_key(utils.base64_url_decode(
        'BNhngQqTT1bPKxGuB6FhbPTAeNVFl8PKGGSGo5W06xWIReutm6ix6JPivqnbvkydY-1uDQTr-5e6t70G01Bb5JA')),
    
    107: utils.base64_url_decode('rsSl4OfJIffO0Fxp6oBgGqJtniM8eyhi5lwlOiVZnwGrn_qnTch5fXbJwpAbnvoIa6VS00MeNShBvDo6bNIR2RRuq4lkgHUXNfap79l8JDi6xllfVLKRn5psVrGqXkybxjJH9UNQWJKr5TurXRnG9Wll0xXCC6ppHNszZ3e7D_xt5kFO2NS5PVl83uNp-Qp7iRAzcEtizvB55pkrAbyGkAALlCqsOSMPWXI544ult8EVCgU1CRk8vMsNSmNG8mO3FcCg0rmA7ljNdSQPQjQ231NJqDeRdlUAZclK8gks3WKF0CIsbVmbTZICFesd42Cw9CbHusZUjKoyVIDPVowFmHg72kcmPovBwMuesGg3coAj_NoFAlSyiXsvgPNMDciND-Z7OiRpK-eG6RGyUvhcdlw6k5FzjfNab5Zix9hHkoZhkyG-h9exzTxxgdeu6AMLEKl2QHtXpqle4zelOSiOtkgC8BRyPfjD5PBwrJsduwoXf0KljDXP0ceAmPbMaSMabeMj3CJY8OuHZOIxzQF2J8xEnAC9wuOD2ElNcVyOQ6lyFCueXfofHce_gMAIZpABZVZDxsB2jLBW1VF1yksRb1MAjPYBHFV7YJhHyiMI34VRbPo1o3lq9vk-4rwPwYUWDWQePDUkiYuxQTs36WwXVAtY-XOF9HMnkRjK25sqV_uwzbAIHAyf8SomVHUX7AtjyMYu52d33kkHhiA7ofqXjwBK69odR8Ckzam-egKkuUWlkPJeDXyR_AhpYhAqbzqgQHw7QhpEayBIS9xRcCixONLGkKtn8xIs-6HKhPCjTEDEN_IjVxM-HEY_rHpY_wSWibtNPEPAgAEtZSQIWyjJyPMRYTEgJZEBUUk1hiuNi_FFiNM71wkJldxngipdWYd9KFt5shExO4CAzxtd3MOTrHQEBuXNz6GL50diBJuioRR5QhgCddNejAcet8Ul0duAXuCyI2QDZnCQf0RO97Z9alwYllbA67EZMScBq6s81lAqqXWPJNNWQbQEVzidmdW28ZIbaOaPLOUuIqYJv_J60XuLLcYP4hrMBANqtwAb_HNlXGaW06vJT7wasEMzhDKVNSpFs4VYSMk1tIR6wjspGYJRGGE7hpiaDCPKOQRe24Y2HPJEBmNGWmMjREKpZYKg2nsV9nWvDVShKol1JpZM2kI9AEQPIIo9ZiHBleh_OnynWcCVAdl9ZsOkpOtMFPZap8gooqqMt2FO-gofSpGkFkNs41a5gxGeqRETiBsoa-ZNyqq2wJm77qJqSvC54oGOjFE_mfJBH0I4Fahy6Kkm-zKrJEAuehaVTXVHamgJeSkfLemt3WVlgPwZjNJMh5FsM8W8rclE78yI2WYpY9i0RhOJkNViBGcn5EovgERJPEsLO7SBviJwetmUQyUVbOAyX4ag_cBJ2fmUkwVQuhV6PdsnTqFfV2dM2ptbQgcopypvHyggh1vFooMYDIUCZ7qfBZYx7ZclV0woecJGjiK9mKgTlumnHtkx1zCETtNubQaDANkpAlZkKuS42WczUDEzpye8OpeYgaF6NIolqNFs_plgZVhg9_ZBEIZcnNGd1sgbg3it_Rk7EZXJDHB_6cWoS8VW1Wcq72FBpFDOWDiiCapw0QknC9pfB_gV7zm6nJpzFRcInIqGuNNJdMcCbmPAV0cKBxGR7PfKS4KCLoTCGctS3fKpE-Q-ZJBNwWRwB-cogesufQdr1oKJ3xXJtzGcoMK2n9OSAAStt3A_V-YvkVVzb0Z32HMG79NgAAeCG9xXkidVLIpzLuhg4AQRVzpXf8gry6qBZUppbPCriSSBr-vDlJIHh6gu7-y1cLi2zHinriOoElMK3fWI1JO7HUItxLCHrkzJt4R2N9nOD8gDqIK16-OG9SssQNlex5e0MVkbAA0BR1mn7MSTBvevw2VcsTJoIxXEIjS87fRvuadwrKqw3nKFOPSCZzgC7XFtzxIpazSCGWi_5RSDWnSXGLJvNcKhcvgfpgk4jSoEdDIJ30FUDFzHkusUnfVAbTnCIWCYDKWyk7G8bsRcVZwNxwKJ7G2Mz4a3yrkYuxaFmGJX5EdCEM4EWceF5rVW3ZQuvzo'),

    124: utils.base64_url_decode('oOWRIAhfmuFV0WiH3QxnN1O81VqlUdPOXJqxIXpKFKFxZoJfKuGSPRZDzbhFYuwQccNswyJlvMZ0C5GuPfwoGWyPt2FOOKcoM8rASDpr1liu5nRmiBLFKTxMG6qccITD4XZyx6kb8KZZNnyu1euSQGE7dVl-DIM1ySi5MKNRJgWr3GpbhJA0oJxntxp_WWldAnqEq2tukWoKici34YEIhnQeXnBtekVAM0U7j7FzHEa5BaKdbIpP74VAS7ScsSMcRoloQWSsg5eIOPcAT7ZcycUhtbii7om6NQESEJxhUdjMWTTFiUGEoRBgtJYY59wkx0IvQbqUT8qSk0Ik3fasfjIRQehWeKk670KfFBswHRqgrNqY37wCUPOuDTKj4mnOq5gkQSiu55GvYzpUV4m4YJMxRPgp-RzPYwkbvKtZIKgMsLOeR0aGCTApdUAn3FoxQNxgLUqQW-aMNyUtHIsw9ZwXxnQAmEkif5UNiGDDfgScmkhKHKtC00FtRwNFRmaZuLUwqrly4DKnzfwJOJjPADCDSpoelwxQI7JE1yMZ9_UWxwSAk5AgFANXCfubrsl7J7ihFaywx-UhWGUX24xByXHAsGW_hPAROPV-r9lBYktaFkBfZmojijRCO6d0oEVzofJpkQMjZmVEzyZoiFw1mJMXppoSWVB_lEK_LpisWaUmT1JztoANlLZcb5fBktpihMNA7NHB_ioKdDWGNxa0miutZqhWDPOs87gOv8Nu70RdFxoUGnCMgAQwrHErebVdZKCGOxd8fYOrGeoH0kWC9mA7-8GKQqdsmOUtVcyQToCrsPkXBvjKhvqwfMirsjk70uiZ6QABdBy7j9svCyiyjaVHJYiSfRJDqNB47PyVskhH3WsnPqhfKcQroTI6pTnCYdJeJHgqKCp2ICeWZYKbRbeKQOI__DmYp2C1AB1PB7nFD1AVuvnGnOeLaRaE72h1dNyVQIFyzIOw8WY24-B_g1JXUmyaiQU4zvooGJlCrmm6n_MN36u0R2cwWwp9FjQ8bWMYCtqbSXtwtqQrM0PIKHxteUqqS6kWmjmy7_hPUwYbYiEszGKYI3fFD6HLutim8PISh6yDlflwzhaZO4KjewYc0TdKpsetmPF9AsBTlBciPylO66k9iEnCwIBgHSqtDraUUNVRbNaUz_VSixV_uEI8ZvoBzhExWwvH1hxC0yRdKskZ9GdiUzle-iAR4YBQ0oiXP8uDFCjF7qg__kHAOPtWBjKjN3tXwCmwJntwxURxbNAFqaGScqJSwGkQlGHOW_FLlRkZOgN_ztpDyKx4Trq4SgOd-KFiAee0GgpG9Qoq0_fHYJi6XsKdLiXMd5ZTUAWokCk4VoZeJYNY75Z4bkZFEgnCc5OjFvJmKwNzWvu5_ed5QoiLxeAWdpsyoGTKxruJR9VHCqMWkZieTnt-tQGNXqcy2Zqc2nBz8muk1gjNl6t2cZOvnACaW4nNxhYlTKHN49zDLPYmVzQU7YAEdLU-tIxv_IGOG9ulKhRdoYCrNgOInQVp7zJUSVIVDoK9jmxxrutMyyl0xbesB8lYeAO7f5DCuOF5Skq4KDHMY2GAo2zLIHJi4lR7mTirKgClyBUUBLZJAQSeArinnyRGy2Y9aBucHbdqvnqqjBgFXnFDZLaseDu0bMAGsVNLqHMUfaCq5nhHUDIe-pBaMuGmq9pMbMp1kNQj8ReJVEqBLAi2ZcR1QeK8zuyw98JF4cLAvZJ93PNZmdO87UmpBUJL72SXmKUJlzZtF2lma1QajwYCOTlyQcNP3ckd3Kit0VifCPVxJaqjxCDLnhiaQCALLFZnA7UuH8FEWeJZdpyxYEOqzOwA1Qq7JjYYdWJ-oUSfDGl6dgPFpIkVt2h37FFDz4hOCzM-SIgqlEqoA6rGDCAWrvSviveslAVUR2iDilKylpKiU_K2j2hKFnZ7B0Qv-rF-uUEHG-ZYzoOmkImArdeav1i7U-S4DZSuENJnO4NiwKlyxcAfrcd_GYIGolWa5pDPIctVwjqbUthGxzukiGku76sufqu2fRdPauLLuMdTnf6vXN0TRo-RPbf8GrijSi9UN-52OU7E7C7qUJLExlg'),

    136: utils.base64_url_decode('F9FKL1aEqbMMsaSH-Ig3EOa1rJUdL1vPAXE3wcFSpbw8yUgI3NWbScM_S3ho3EQVxduSjTBWfpcbsVtkx6c5QauUYVx3rtx5bggMr-V_KSTC5RgYpkIZwHSSoxoO-PVamOWpnGKbNAsVsmQWc8Wi8JMQHDFn7uw5pVMZWEq5uNJRLAKvqlVo4Ux1dTSIaQgsBfLNvYZO9qFpc7XClaU-NhfHecNm3hEHQgmlixxs0HbOQqmi90YrCZwS3mkjFgvANauTmhTFiuWbgoUb3EWhausazlQ3A5tmjyRRm8ISniVrCmOrbEy-92qe2zasEyzL4mpdWUNjzCQC6qrKc4KfyHaJhwdaqocYp1VmwEmSrmdv5vKpHoSGcAZECMOFQVENuuEXlcsG7kYEOnEn0llllgOTbZwNsrIpVjHAKGJIaOCjxOsc46dB1XozHQuZs_QjZRpKEPsJJjcN3YVwglaDuLB3XgditEJJ1okrWYgC4ehHqkKYaSSoT_BTh6e8jqesYpF5SOjGMtAS0piZG_zGXxgYuCaZUUptaKi2FdyftfgCJEtLF9nFrNI_GOosDcydBBW2Z0sRf1aUDjI3nJKvMNokITQ77nRHj8yjoeEhDAZ6etm-jTDCROHIePoojgOwpRiTJRxeARy9m9i2BWGZuoq93eVxzuMv9nbFT5Nkpxwo1YnK0qAhp6ArkLShXIMy7dkLQRUVtVqKgPl2lyVwqiWSazM_t2KmAyY9LYJ9xCIxVNJUCvNrZzELrIsJdRRq9Cd0KBhuEmxUwGDD01qNzVOclgwnyQDMmTNHtnS46icX1AlDwkq3V3a1xDhF14SMwVZLHkixjyowVGKFoEswd6Ux2GAa5OV-8JODWVGxhIgtVspZklautfGMlXRl9sh8UiC63dyorsPHp8QrK7uBp2ZAhkmQDFIrrQydUhYkgUtEA3A9xhodaOa9XyZ6GVXFEDB1Q3iti2BkoaBZcLId8MSgjahOUzq4YYMT0mwP-orEkgujv2BhSmsuFkCuumksSxUOzpia96lsfpbN--utsiIhmqgm9rM9NAcj5mMbCwcuuYBbaPhW8QjAhYt_2uC53cEK4BUxgwUN-yCfMqGZw7WlIlemuUR5zMAksTyWPsq8esdfHnW_Q-Wh8shTOJQRDzkvo4KVBjIKoPJPOwKmo_Uv00gIiwB59imnQhEm7MYyW5sudNkDlwRjs_ehtYVTgiVyiBRKH3rKVmJQXSAbkVVuadyMZLQy6SkWvbmpekUzwgCEdYZjs3Mg6vXBiIGZ6Ym-K7Zsr7CzbmCWrcZblifFrOEIEagV7hGbyeFmIpZ-tVwVEjgpTPLAbqxfbtyHNuuK2RxN5NMLw7VxzJJTOTwvddk9OTNJk2Q5bMZJd-g258aOU-qmDaBIyYaPuHpS_3kjg0s8ZXG0w8MOZGN2-eaq8bWR3TbFd-ujsjR2sSkYVeYGcSJ6XvtF7UtXL7CfE2ujRMd8k_lW6tbDZ4uA17Bv2XVmo1cWENYiy2V5CXJk4Um9qRathlxRtjsifPaskYx26TC2yFlYNcJ-7CwKwXRvg4UWMSY2ngN53RUJigoQ82li5jsf3XtQwBIt58Qy6xlTzDST1scfTOuyc_AwiLgKECOCYxSTimiq4qOvszBJp_AAHGNHdXsgoxiTlkNDL6QIL-pIDcu374okz6m5e4t28wwWiDWPhWu1wAFmp0tsK8M-d-Z4UVY8FmYHrYgYNnA7i1jHUiwYijhGlyV3KUiWhqOxiGfN4LYRcJKi0vmlUox977F3yqR9BMMayIduHzirsCS6SqCcW3dZskUbk9jKLLBr8_IdmuaoZFNGnmUAQucOsHca6qpM3np-kVkI_Dl8ohAGcOOlDWhTr-CGaXcd3xJ63QQGMLYRFJirkUMP26qu6hqbhkuZXiO712laX4ybdUdmxde2GkmDnLyzhYOQSSUiMmDDYgmjbUc3GCcVrCRHmsbJTykq6neQB_Kj1lOFlAate4RDU_LGXyWxpImuQpHCqMazJpWCo-GauACBSBhFDucovzKbXjeds6Zpq3lBK_T9EaPvGASD6FO23qv-HxUEyHgnW-VkHhVirk4')
}   # type: Dict[int, Union[rsa.RSAPublicKey, ec.EllipticCurvePublicKey, Dict[str, Union[ec.EllipticCurvePublicKey, bytes]]]]


# A discovered EC key ID is 7 to 99. IDs 1 to 6 are RSA. IDs of 100 or more are ML-KEM.
MAX_EC_KEY_ID = 99


def encrypt_with_keeper_key(context, data: bytes) -> bytes:
    server_public_key = get_server_public_key(context)
    key_id = context.server_key_id
    if 1 <= key_id <= 6:
        return crypto.encrypt_rsa(data, server_public_key)
    elif 7 <= key_id <= MAX_EC_KEY_ID:
        return crypto.encrypt_ec(data, server_public_key)
    else:
        raise KeeperApiError('invalid_key_id', f'Key ID \"{key_id}\" is not valid.')


# Self-managed Keeper deployments generate their own transmission key pair at install
# time. None of SERVER_PUBLIC_KEYS belongs to them, and they normally use key id 7,
# which SERVER_PUBLIC_KEYS also defines, so the id alone cannot tell the keys apart.
# A host that is not a Keeper cloud host therefore gets its key from, in order:
#   1. `server <host> --key-id <id> --public-key <key>`, saved as "server_keys" in config.json
#   2. the KEEPER_SERVER_PUBLIC_KEY (and KEEPER_SERVER_PUBLIC_KEY_ID) environment variables
#   3. the deployment itself: GET <host>/api/rest/server_public_key, or on older
#      deployments GET <host>/status/api/connect, and only over a verified HTTPS connection
# and falls back to SERVER_PUBLIC_KEYS only when none of these is available.
# When the deployment also publishes an ML-KEM key (mlKemPublicKeyId, mlKemPublicKey), Commander
# sends the transmission key with hybrid QRC encryption to that host.
KEEPER_CLOUD_DOMAINS = ('keepersecurity.com', 'keepersecurity.eu', 'keepersecurity.com.au',
                        'keepersecurity.ca', 'keepersecurity.jp', 'keepersecurity.us')
SERVER_KEY_ENDPOINT = 'server_public_key'           # under <host>/api/rest/
LEGACY_SERVER_KEY_PATH = '/status/api/connect'      # status service of older deployments
SERVER_KEY_FETCH_TIMEOUT = (5, 10)


class SelfManagedServerKey(NamedTuple):
    key_id: int
    public_key: str        # base64url, 65-byte uncompressed P-256 point
    source: str            # where the key came from, for messages
    fetched: bool = False  # True: published by the server; False: set by the user
    router_url: Optional[str] = None   # "routerUrl" of the server reply, already validated
    mlkem_key_id: Optional[int] = None       # "mlKemPublicKeyId" of the server reply, 100 or more
    mlkem_public_key: Optional[bytes] = None  # raw ML-KEM public key of the server reply


_configured_server_keys = {}   # type: Dict[str, SelfManagedServerKey]
# host -> its key, or None when none was found. None is looked up again once
# when the server rejects a key, so one failed fetch does not last the whole process.
_resolved_server_keys = {}     # type: Dict[str, Optional[SelfManagedServerKey]]
_server_key_errors = {}        # type: Dict[str, str]


def server_host(server):   # type: (str) -> str
    """Lower-case host[:port] of a server name or URL."""
    if '://' not in server:
        server = 'https://' + server
    return urlparse(server).netloc.lower()


def is_keeper_cloud_host(server):   # type: (str) -> bool
    try:
        hostname = urlparse(server if '://' in server else 'https://' + server).hostname or ''
        hostname = hostname.encode('idna').decode('ascii').lower()
    except (ValueError, UnicodeError):
        return False
    return any(hostname == d or hostname.endswith('.' + d) for d in KEEPER_CLOUD_DOMAINS)


def server_key_fingerprint(public_key):   # type: (str) -> str
    """SSH-style SHA256 fingerprint, the same value a self-managed deployment prints at install."""
    digest = hashlib.sha256(utils.base64_url_decode(public_key)).digest()
    return 'SHA256:' + base64.b64encode(digest).decode().rstrip('=')


def _fingerprint_matches(published, public_key):   # type: (str, str) -> Optional[bool]
    """Compare a fingerprint a server published with its key. None: not a SHA256 fingerprint."""
    digest = hashlib.sha256(utils.base64_url_decode(public_key)).digest()
    value = published.strip()
    if value.upper().startswith('SHA256:'):
        value = value[7:]
    value = value.rstrip('=')
    candidates = {
        base64.b64encode(digest).decode().rstrip('='),
        base64.urlsafe_b64encode(digest).decode().rstrip('='),
    }
    if value in candidates:
        return True
    if value.replace(':', '').lower() == digest.hex():
        return True
    hex_like = all(c in '0123456789abcdefABCDEF:' for c in value)
    if (hex_like and len(value.replace(':', '')) == 64) or len(value) == 43:
        return False
    return None


def _make_server_key(key_id, public_key, source, fetched=False):
    key_id = int(key_id)
    if not 7 <= key_id <= MAX_EC_KEY_ID:
        raise ValueError(f'Server key ID {key_id} is not valid. A self-managed server uses an EC key, ID 7 to {MAX_EC_KEY_ID}.')
    try:
        crypto.load_ec_public_key(utils.base64_url_decode(public_key))
    except Exception:
        raise ValueError('Server public key is not a base64url encoded EC P-256 public key.')
    return SelfManagedServerKey(key_id, public_key, source, fetched)


def set_server_public_key(server, key_id, public_key):   # type: (str, int, str) -> SelfManagedServerKey
    """Use this key for this host. Raises ValueError if the key is not usable."""
    host = server_host(server)
    key = _make_server_key(key_id, public_key, 'from config.json')
    _configured_server_keys[host] = key
    _resolved_server_keys.pop(host, None)
    _server_key_errors.pop(host, None)
    return key


def forget_fetched_server_key(server):   # type: (str) -> None
    """Drop the key that was fetched for this host. The next request fetches it as on first use."""
    host = server_host(server)
    key = _resolved_server_keys.get(host)
    if key is not None and key.fetched:
        del _resolved_server_keys[host]


def get_configured_server_key(server):   # type: (str) -> Optional[SelfManagedServerKey]
    return _configured_server_keys.get(server_host(server))


def clear_server_public_key(server):   # type: (str) -> None
    host = server_host(server)
    _configured_server_keys.pop(host, None)
    _resolved_server_keys.pop(host, None)
    _server_key_errors.pop(host, None)


def is_server_insecure(server):   # type: (str) -> bool
    return server_host(server) in INSECURE_SERVER_HOSTS


def set_server_insecure(server, insecure):   # type: (str, bool) -> None
    """Skip (or stop skipping) TLS certificate checks for this one self-managed host."""
    host = server_host(server)
    if insecure:
        if is_keeper_cloud_host(host):
            raise ValueError(f'{host} is a Keeper cloud host. Its certificate is always checked.')
        INSECURE_SERVER_HOSTS.add(host)
        warnings.simplefilter('ignore', InsecureRequestWarning)
    else:
        INSECURE_SERVER_HOSTS.discard(host)
    # A key found over the old connection settings is looked up again.
    _resolved_server_keys.pop(host, None)
    _server_key_errors.pop(host, None)


def load_server_keys(config):   # type: (dict) -> None
    """Load the "server_keys" property of config.json:
    {"<host>": {"key_id": 7, "public_key": "...", "insecure": true}}, every field optional."""
    server_keys = config.get('server_keys') if isinstance(config, dict) else None
    if not isinstance(server_keys, dict):
        return
    for host, entry in server_keys.items():
        if not isinstance(entry, dict):
            logging.warning('config.json: server key for "%s" is ignored: not an object', host)
            continue
        if entry.get('insecure') is True:
            try:
                set_server_insecure(host, True)
            except ValueError as e:
                logging.warning('config.json: "insecure" for "%s" is ignored: %s', host, e)
        if 'key_id' in entry or 'public_key' in entry:
            try:
                set_server_public_key(host, entry['key_id'], entry['public_key'])
            except Exception as e:
                logging.warning('config.json: server key for "%s" is ignored: %s', host, e)


def _unverified_reason(context):   # type: (RestApiContext) -> Optional[str]
    """Why the connection to this server is not TLS-verified, or None when it is."""
    if urlparse(context.server_base).scheme != 'https':
        return 'plain HTTP'
    if context.certificate_check is False:
        if is_server_insecure(context.server_base):
            return 'TLS certificate checks are off for this host: server --insecure'
        return 'TLS certificate checks are off'
    return None


def parse_router_url(value):   # type: (object) -> Optional[str]
    """The validated "routerUrl" of a server key reply, or None. The value is https://<host>[:port] with no
    credentials, path, query, or fragment. An invalid value is logged and ignored."""
    if value is None:
        return None
    try:
        # Imported here: constants does not import this module at load time.
        from .constants import parse_router_override
        if not isinstance(value, str) or not value.lower().startswith('https://') or value.endswith('/'):
            raise ValueError('it must be https://<host>[:port] with no path')
        parse_router_override(value, 'routerUrl')
        return value
    except ValueError as e:
        logging.warning('The routerUrl of the server is ignored: %s', e)
        return None


def get_discovered_router_url(server):   # type: (str) -> Optional[str]
    """The "routerUrl" that this self-managed host published, or None."""
    key = _resolved_server_keys.get(server_host(server))
    return parse_router_url(key.router_url) if key else None


def _with_mlkem_key(key, server_key):   # type: (SelfManagedServerKey, dict) -> SelfManagedServerKey
    """Add the ML-KEM key of a server reply. A missing or invalid ML-KEM key leaves the EC key alone."""
    from .qrc.qrc_crypto import MLKEM_1024_KEY_SIZE, MLKEM_768_KEY_SIZE
    key_id = server_key.get('mlKemPublicKeyId')
    public_key = server_key.get('mlKemPublicKey')
    if key_id is None and public_key is None:
        return key
    try:
        if key_id is None or public_key is None:
            raise ValueError('the reply has only one of mlKemPublicKeyId and mlKemPublicKey')
        if isinstance(key_id, bool) or not isinstance(key_id, int) or key_id < 100:
            raise ValueError('the key ID is not an integer of 100 or more')
        mlkem_key = utils.base64_url_decode(public_key)
        if len(mlkem_key) not in (MLKEM_1024_KEY_SIZE, MLKEM_768_KEY_SIZE):
            raise ValueError(f'the key has {len(mlkem_key)} bytes, not {MLKEM_1024_KEY_SIZE} or {MLKEM_768_KEY_SIZE}')
    except Exception as e:
        logging.warning('The ML-KEM key of the server is ignored: %s', e)
        return key
    return key._replace(mlkem_key_id=key_id, mlkem_public_key=mlkem_key)


def get_self_managed_mlkem_key(context):   # type: (RestApiContext) -> Optional[Tuple[int, bytes]]
    """(key ID, raw public key) of the ML-KEM key that this self-managed host published, or None."""
    key = get_self_managed_server_key(context)
    if key is None or key.mlkem_key_id is None or key.mlkem_public_key is None:
        return None
    return key.mlkem_key_id, key.mlkem_public_key


def _fetch_server_key_from(context, url):   # type: (RestApiContext, str) -> SelfManagedServerKey
    rs = requests.get(url, proxies=context.proxies, verify=context.certificate_check,
                      timeout=SERVER_KEY_FETCH_TIMEOUT)
    rs.raise_for_status()
    try:
        server_key = rs.json()
    except ValueError:
        raise ValueError('did not return JSON')
    if not isinstance(server_key, dict):
        raise ValueError('did not return a server key')
    public_key = server_key.get('serverPublicKey')
    key_id = server_key.get('serverPublicKeyId')
    if not public_key or not key_id:
        raise ValueError(f'has no server key: {server_key.get("error") or "serverPublicKey is missing"}')
    key = _make_server_key(key_id, public_key, f'fetched from {url}', fetched=True)
    key = key._replace(router_url=parse_router_url(server_key.get('routerUrl')))
    key = _with_mlkem_key(key, server_key)
    published = server_key.get('fingerprint')
    if isinstance(published, str) and published:
        if _fingerprint_matches(published, public_key) is False:
            raise ValueError(f'the fingerprint it published ({published}) does not match its key '
                             f'({server_key_fingerprint(public_key)})')
    return key


def _fetch_server_key(context, host):   # type: (RestApiContext, str) -> SelfManagedServerKey
    scheme = urlparse(context.server_base).scheme or 'https'
    urls = (context.server_base + SERVER_KEY_ENDPOINT, f'{scheme}://{host}{LEGACY_SERVER_KEY_PATH}')
    errors = []
    for url in urls:
        try:
            key = _fetch_server_key_from(context, url)
        except Exception as e:
            errors.append(f'{url}: {e}')
            continue
        logging.info('Server key of %s: key ID %d, %s (fetched from %s)',
                     host, key.key_id, server_key_fingerprint(key.public_key), url)
        return key
    raise ValueError('; '.join(errors))


def _environment_server_key():   # type: () -> Optional[SelfManagedServerKey]
    env_key = os.environ.get('KEEPER_SERVER_PUBLIC_KEY')
    if not env_key:
        return None
    # KEEPER_SERVER_KEY_ID is the name an early build of this change used.
    key_id = os.environ.get('KEEPER_SERVER_PUBLIC_KEY_ID') or os.environ.get('KEEPER_SERVER_KEY_ID') or 7
    try:
        return _make_server_key(key_id, env_key, 'from KEEPER_SERVER_PUBLIC_KEY')
    except ValueError as e:
        raise KeeperApiError('invalid_server_key', f'KEEPER_SERVER_PUBLIC_KEY: {e}')


def get_self_managed_server_key(context):   # type: (RestApiContext) -> Optional[SelfManagedServerKey]
    """This host's own server key, or None for a Keeper cloud host or when it cannot be found."""
    server_base = getattr(context, 'server_base', None)
    if not isinstance(server_base, str):
        return None
    host = server_host(server_base)
    if is_keeper_cloud_host(host):
        return None
    if host in _resolved_server_keys:
        return _resolved_server_keys[host]

    key = _configured_server_keys.get(host) or _environment_server_key()
    reason = _unverified_reason(context)
    if key is None:
        if reason:
            # Anyone between Commander and the server could replace a key fetched
            # over this connection. Keep the built-in keys and explain if they fail.
            _server_key_errors[host] = (f'the connection is not verified ({reason}), '
                                        f'so Commander does not fetch the key')
        else:
            try:
                key = _fetch_server_key(context, host)
            except Exception as e:
                # Not a self-managed deployment, or not reachable. Keep the built-in keys,
                # and explain if the server rejects them.
                _server_key_errors[host] = str(e)
                logging.debug('Server key of %s could not be fetched: %s', host, e)
    elif reason:
        logging.warning('The connection to %s is not verified (%s). Using the server key %s: key ID %d, %s',
                        host, reason, key.source, key.key_id, server_key_fingerprint(key.public_key))
    _resolved_server_keys[host] = key
    return key


def refetch_server_key(context):   # type: (RestApiContext) -> Optional[SelfManagedServerKey]
    """After the server rejected a key: look for its key again, unless the user set it.
    Returns the new key, or None when there is no other key to try."""
    host = server_host(context.server_base)
    old_key = _resolved_server_keys.get(host)
    if old_key is not None and not old_key.fetched:
        return None
    _resolved_server_keys.pop(host, None)
    _server_key_errors.pop(host, None)
    new_key = get_self_managed_server_key(context)
    if new_key is None:
        if old_key is not None:
            _resolved_server_keys[host] = old_key
        return None
    if old_key is None:
        return new_key
    if (new_key.key_id, new_key.public_key) == (old_key.key_id, old_key.public_key):
        return None
    if new_key.key_id != old_key.key_id:
        # A new key ID is a key rotation. Commander keeps one key per host, so the new key replaces the old key.
        return new_key
    # The same key ID with another public key is a change. Keep the old key and fail.
    # The user accepts the new key when the user enters the server again (forget_fetched_server_key).
    _resolved_server_keys[host] = old_key
    raise KeeperApiError('server_key_changed',
                         f'The server key changed. Contact your administrator. {host} now has the server key '
                         f'with key ID {new_key.key_id}, {server_key_fingerprint(new_key.public_key)}. '
                         f'To trust it, enter the server again: server {host}')


def get_server_public_key(context):   # type: (RestApiContext) -> Union[rsa.RSAPublicKey, ec.EllipticCurvePublicKey]
    """The public key to encrypt a transmission key to. Also sets context.server_key_id to its ID."""
    key = get_self_managed_server_key(context)
    if key is None:
        return SERVER_PUBLIC_KEYS[context.server_key_id]
    if context.server_key_id != key.key_id:
        context.server_key_id = key.key_id
    return crypto.load_ec_public_key(utils.base64_url_decode(key.public_key))


def self_managed_key_error(context):   # type: (RestApiContext) -> str
    """Why a host that is not a Keeper cloud host rejected the transmission key."""
    host = server_host(context.server_base)
    key = _resolved_server_keys.get(host)
    if key:
        return (f'{host} rejected the server key {key.source} (key ID {key.key_id}, '
                f'{server_key_fingerprint(key.public_key)}). Compare this fingerprint with the one the '
                f'deployment shows, or set the key: server {host} --key-id <ID> --public-key <KEY>')
    reason = _server_key_errors.get(host) or 'not found'
    return (f'{host} is not a Keeper cloud host and does not accept Keeper\'s server keys. Its own key '
            f'could not be found: {reason}. '
            f'Set it: server {host} --key-id <ID> --public-key <KEY>')


DEFAULT_TIMEOUT = (15, 300)


def execute_rest(context, endpoint, payload, timeout=None):
    # type: (RestApiContext, str, proto.ApiRequestPayload, ...) -> Optional[Union[bytes, dict]]
    if not context.transmission_key:
        context.transmission_key = os.urandom(32)

    if not context.server_key_id:
        context.server_key_id = 7

    run_request = True
    server_key_refetched = False
    throttle_retries = 0
    max_throttle_retries = 3
    while run_request:
        run_request = False

        api_request = proto.ApiRequest()
        qrc_success = False
        
        # Try QRC encryption if qrc_key_id is available
        if context.qrc_key_id and context.qrc_key_id >= 100:
            if is_keeper_cloud_host(context.server_base):
                qrc_mlkem_key = SERVER_PUBLIC_KEYS.get(context.qrc_key_id)
            else:
                # A self-managed host never uses a built-in key: only the key that it published.
                self_managed_mlkem = get_self_managed_mlkem_key(context)
                qrc_mlkem_key = self_managed_mlkem[1] if self_managed_mlkem and self_managed_mlkem[0] == context.qrc_key_id else None
            if qrc_mlkem_key and isinstance(qrc_mlkem_key, bytes):
                try:
                    logging.debug(f"Using QRC hybrid encryption (ML-KEM key ID: {context.qrc_key_id}, EC key ID: {context.server_key_id})")

                    if not context.client_ec_private_key:
                        context.client_ec_private_key = crypto.generate_ec_key()[0]
                    
                    from .qrc.qrc_crypto import encrypt_qrc
                    ec_public_key = get_server_public_key(context)
                    qrc_message = encrypt_qrc(context.transmission_key, context.client_ec_private_key, ec_public_key, qrc_mlkem_key)

                    api_request.qrcMessageKey.clientEcPublicKey = qrc_message['client_ec_public_key']
                    api_request.qrcMessageKey.mlKemEncapsulatedKey = qrc_message['ml_kem_encapsulated_key']
                    api_request.qrcMessageKey.data = qrc_message['data']
                    api_request.qrcMessageKey.msgVersion = qrc_message['msg_version']
                    api_request.qrcMessageKey.ecKeyId = context.server_key_id
                    
                    qrc_success = True
                except Exception as e:
                    logging.warning(f"QRC encryption failed ({e}), falling back to EC encryption")
                    context.disable_qrc()
        
        # Fallback to EC encryption if QRC not available or failed
        if not qrc_success:
            server_public_key = get_server_public_key(context)
            if isinstance(server_public_key, rsa.RSAPublicKey):
                api_request.encryptedTransmissionKey = crypto.encrypt_rsa(context.transmission_key, server_public_key)
            elif isinstance(server_public_key, ec.EllipticCurvePublicKey):
                api_request.encryptedTransmissionKey = crypto.encrypt_ec(context.transmission_key, server_public_key)
            else:
                raise ValueError('Invalid server public key')
        
        api_request.publicKeyId = context.qrc_key_id if qrc_success else context.server_key_id
        api_request.locale = context.locale or 'en_US'

        api_request.encryptedPayload = crypto.encrypt_aes_v2(payload.SerializeToString(), context.transmission_key)

        request_data = api_request.SerializeToString()
        if endpoint.startswith('https://'):
            url = endpoint
        else:
            url = context.server_base + endpoint

        try:
            rs = requests.post(url, data=request_data, headers={'Content-Type': 'application/octet-stream'},
                               proxies=context.proxies, verify=context.certificate_check,
                               timeout=timeout or DEFAULT_TIMEOUT)
        except requests.exceptions.SSLError as e:
            doc_url = 'https://docs.keeper.io/keeperpam/commander-cli/troubleshooting-commander-cli#ssl-certificate-errors'
            if len(e.args) > 0:
                inner_e = e.args[0]
                if hasattr(inner_e, 'reason'):
                    reason = getattr(inner_e, 'reason')
                    if isinstance(reason, Exception) and hasattr(reason, 'args'):
                        args = getattr(reason, 'args')
                        if isinstance(args, tuple) and len(args) > 0:
                            inner_e = args[0]
                            if isinstance(inner_e, ssl.SSLCertVerificationError):
                                raise Error(f'Certificate validation error. More info:\n{doc_url}')
            raise e

        content_type = rs.headers.get('Content-Type') or ''
        if rs.status_code == 200:
            if content_type == 'application/json':
                return rs.json()

            rs_body = rs.content
            if rs_body:
                rs_body = crypto.decrypt_aes_v2(rs.content, context.transmission_key)
            return rs_body
        elif rs.status_code >= 400:
            if content_type.startswith('application/json'):
                failure = rs.json()
                if isinstance(failure, list):
                    failure = failure[0] if failure else {}
                logging.debug('<<< Response Error: [%s]', failure)
                if rs.status_code == 401:
                    if failure.get('error') == 'key':
                        if qrc_success and not is_keeper_cloud_host(context.server_base):
                            # The server key may have changed. Look for it once, and send QRC again with it.
                            # Without a new key, the server may not accept QRC. Send EC only.
                            if not server_key_refetched:
                                server_key_refetched = True
                                if refetch_server_key(context) is not None:
                                    context.reset_qrc_key()
                                    run_request = True
                                    continue
                            context.disable_qrc()
                            run_request = True
                            continue
                        if not is_keeper_cloud_host(context.server_base) and (
                                get_self_managed_server_key(context) is not None
                                or failure.get('key_id') not in SERVER_PUBLIC_KEYS):
                            # A self-managed server has one key, and it was not the one
                            # used. Retrying with another built-in key cannot help, but the
                            # server's key may have changed, or not been reachable before.
                            if not server_key_refetched:
                                server_key_refetched = True
                                if refetch_server_key(context) is not None:
                                    run_request = True
                                    continue
                            raise KeeperApiError('key', self_managed_key_error(context))
                        server_key_id = failure['key_id']
                        if 'qrc_ec_key_id' in failure:
                            qrc_ec_key_id = failure['qrc_ec_key_id']
                            # Defensive check: qrc_ec_key_id must be EC key (7-18)
                            if not (7 <= qrc_ec_key_id <= 18):
                                logging.warning(f"Server returned invalid qrc_ec_key_id={qrc_ec_key_id} (expected EC key 7-18). Falling back to EC-only encryption.")
                                context.disable_qrc()
                            elif context.server_key_id != qrc_ec_key_id:
                                # EC key mismatch: update and retry with QRC
                                logging.debug(f"QRC EC key mismatch: updating from {context.server_key_id} to {qrc_ec_key_id}")
                                context.server_key_id = qrc_ec_key_id
                            run_request = True
                            continue
                        elif server_key_id != context.server_key_id:
                            # If server returns non-EC key without qrc_ec_key_id, disable QRC
                            if not (7 <= server_key_id <= 18):
                                logging.warning(f"Server returned non-EC key_id={server_key_id} without qrc_ec_key_id. Falling back to EC-only encryption.")
                                context.disable_qrc()
                            else:
                                context.server_key_id = server_key_id
                            run_request = True
                            continue
                elif rs.status_code in (403, 429):
                    if failure.get('error') == 'throttled' and not context.fail_on_throttle:
                        throttle_retries += 1
                        if throttle_retries > max_throttle_retries:
                            raise KeeperApiError(failure.get('error'), failure.get('message'))
                        # Parse server's suggested wait time, default to 60s
                        wait_seconds = 60
                        message = failure.get('message', '')
                        wait_match = re.search(r'(\d+)\s*(second|minute)', message, re.IGNORECASE)
                        if wait_match:
                            wait_val = int(wait_match.group(1))
                            if 'minute' in wait_match.group(2).lower():
                                wait_seconds = wait_val * 60
                            else:
                                wait_seconds = wait_val
                        # Cap server suggestion at 5 minutes, then take the larger of suggestion vs backoff
                        wait_seconds = min(wait_seconds, 300)
                        backoff = max(wait_seconds, 30 * (2 ** (throttle_retries - 1)))
                        logging.warning('Throttled (attempt %d/%d), retrying in %d seconds',
                                        throttle_retries, max_throttle_retries, backoff)
                        time.sleep(backoff)
                        run_request = True
                        continue
                elif rs.status_code in (400, 500) and context.qrc_key_id is not None:
                    # Only fall back to EC if the error is QRC-specific
                    # Don't fall back for business logic errors (duplicate, access denied, etc.)
                    error_type = failure.get('error', '')
                    error_msg = failure.get('message', '').lower()
                    
                    # QRC-specific error indicators
                    qrc_errors = ['qrc', 'quantum', 'ml-kem', 'encryption', 'decryption', 'key']
                    is_qrc_error = any(keyword in error_msg for keyword in qrc_errors) or error_type == 'crypto_error'
                    
                    # Business logic errors that shouldn't trigger fallback
                    business_errors = ['duplicate', 'already', 'permission', 'access', 'not found', 'invalid uid']
                    is_business_error = any(keyword in error_msg for keyword in business_errors)
                    
                    if is_qrc_error and not is_business_error:
                        logging.warning(f"QRC encryption error ({error_msg}), falling back to EC encryption")
                    context.disable_qrc()
                    run_request = True
                    continue
                return failure
            else:
                if logging.getLogger().level <= logging.DEBUG:
                    if rs.text:
                        logging.debug('<<< Response Content: [%s]', rs.text)
                    else:
                        logging.debug('<<< HTTP Status: [%s]  Reason: [%s]', rs.status_code, rs.reason)
                raise KeeperApiError(rs.status_code, rs.reason)


def v2_execute(context, rq):
    # type: (RestApiContext, dict) -> Optional[dict]

    api_request_payload = proto.ApiRequestPayload()
    api_request_payload.payload = json.dumps(rq).encode('utf-8')
    rs_data = execute_rest(context, 'vault/execute_v2_command', api_request_payload)
    if rs_data:
        if type(rs_data) is bytes:
            rs = json.loads(rs_data.decode('utf-8'))
            logger = logging.getLogger()
            if logger.level <= logging.DEBUG:
                logger.debug('>>> Request JSON: [%s]', json.dumps(rq, sort_keys=True, indent=4))
                logger.debug('<<< Response JSON: [%s]', json.dumps(rs, sort_keys=True, indent=4))
            return rs

        if type(rs_data) is dict:
            raise KeeperApiError(rs_data['error'], rs_data['message'])
