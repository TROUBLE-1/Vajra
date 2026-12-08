# Copyright (C) 2022 Raunak Parmar, @trouble1_raunak
# All rights reserved to Raunak Parmar

# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.

# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.

# You should have received a copy of the GNU General Public License
# along with this program. If not, see <http://www.gnu.org/licenses/>.

# This tool is meant for educational purposes only. 
# The creator takes no responsibility of any mis-use of this tool.

from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_login import LoginManager
import os, crayons, requests, crayons, time,logging
import psycopg2 as pg
from flask_socketio import SocketIO, emit
from requests_ip_rotator  import ApiGateway


POSTGRES = "postgresql://postgres:Admin123@localhost/postgres"
#POSTGRES = "postgresql://postgres@vajra:Pass123!@vajra.postgres.database.azure.com/postgres?sslmode=require"
BASE_PATH = os.path.dirname(os.path.realpath(__file__))
DB_PATH = os.path.join(BASE_PATH , "site.db")
app = Flask(__name__)
app.config['SECRET_KEY'] = '--------Change-This-----------'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.jinja_env.add_extension('jinja2.ext.loopcontrols')
log = logging.getLogger('werkzeug')
log.setLevel(logging.ERROR)

try:
    sqlite_used = False
    #params = {'host': 'vajra.postgres.database.azure.com','user': 'vajra@vajra','password': 'Pass123!','dbname': 'postgres','sslmode': 'require'}
    #engine = pg.connect(**params)
    engine = pg.connect(POSTGRES)
    app.config['SQLALCHEMY_DATABASE_URI'] = POSTGRES
    app.config['SQLALCHEMY_POOL_TIMEOUT'] = 160
    app.config['SQLALCHEMY_POOL_SIZE'] = 50
except Exception as e:
    print(e)
    print(crayons.yellow(f"[!] Error while connecting to postgress database!", bold=True))
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///site.db'
    print(crayons.green("[+] Sqlite database will be used", bold=True))
    sqlite_used = True

socketio = SocketIO(app, async_mode="threading")

logging.getLogger('sqlalchemy.engine').setLevel(logging.INFO)


sqlite_used = True

db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'info'

public_key  = os.path.join(BASE_PATH, 'ssl', 'server.cert')
private_key = os.path.join(BASE_PATH, 'ssl', 'server.key')

context = (public_key, private_key)

from vajra import routes

# f = open(os.path.join(os.path.dirname(os.path.realpath(__file__)) , "VERSION"),'r').read()
# res = requests.get("https://raw.githubusercontent.com/TROUBLE-1/Vajra/main/Code/vajra/VERSION").text
# if f != res:
#     print(crayons.yellow("[!] Please update the tool to get new modules!\r\n"))
#     time.sleep(3)


'''
try:
    sqlite_used = False
    engine = pg.connect(POSTGRES)
    app.config['SQLALCHEMY_DATABASE_URI'] = 'postgresql://vajra@vajra:Pass123!@vajra.postgres.database.azure.com/postgres?sslmode=require'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config['SQLALCHEMY_POOL_TIMEOUT'] = 20
except Exception as e:
    print(crayons.yellow(f"[!] Error while connecting to postgress database!", bold=True))
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///site.db'
    print(crayons.green("[+] Sqlite database will be used", bold=True))
    sqlite_used = True
'''    