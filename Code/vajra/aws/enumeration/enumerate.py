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

import threading
from vajra import db, app
from vajra.models import *
from vajra.aws.enumeration.iam_enumerate import *
from vajra.aws.enumeration.compute import *
from vajra.aws.enumeration.function import get_client
from vajra.aws.enumeration.all_services import regions
from vajra.aws.enumeration.storages import *
from vajra.aws.enumeration.networks import networks, route53
from concurrent.futures import ThreadPoolExecutor, as_completed


def run_with_app_context(fn, *args):
    """Run a function inside the Flask application context (for use in threads)."""
    with app.app_context():
        return fn(*args)

def start_iam(uuid, victim, client):

    try:
        iam_all_users = client.list_users(MaxItems=1000)   # UserDetailList
    except:
        return
    
    UserDetailList = iam_all_users["Users"]
    GroupDetailList = client.list_groups()["Groups"]
    p1 = threading.Thread(target=iam_users, args=(uuid, victim, UserDetailList, client))
    p2 = threading.Thread(target=iam_groups, args=(uuid, victim, GroupDetailList, UserDetailList, client))
    p3 = threading.Thread(target=iam_roles, args=(uuid, victim, client))
    p4 = threading.Thread(target=iam_policies, args=(uuid, victim, client))
    
    p1.start()
    p2.start()
    p3.start()
    p4.start()

    p1.join()
    p2.join()
    p3.join()
    p4.join()


def startEnumerate(uuid, keyId, secret, session):
    with app.app_context():
        client = get_client(keyId, secret, session, 'sts', None)
        Victim_user = client.get_caller_identity()
        victim = Victim_user["Arn"]
        userId = Victim_user["UserId"]

        p1 = threading.Thread(target=run_with_app_context, args=(start_iam, uuid, victim, get_client(keyId, secret, session, 'iam', "")))
        p2 = threading.Thread(target=run_with_app_context, args=(s3enum, uuid, victim, get_client(keyId, secret, session, 's3', None)))
        p3 = threading.Thread(target=run_with_app_context, args=(route53, uuid, victim, get_client(keyId, secret, session, 'route53', None)))
        p4 = threading.Thread(target=run_with_app_context, args=(cloudfront, uuid, victim, get_client(keyId, secret, session, 'cloudfront', None)))

        p1.start()
        p2.start()
        p3.start()
        p4.start()

        # Compute Services (each task runs in a worker thread with its own app context)
        processes = []
        with ThreadPoolExecutor(max_workers=10) as executor:
            for region in regions:
                processes.append(executor.submit(run_with_app_context, list_ec2_instances, uuid, victim, get_client(keyId, secret, session, 'ec2', region)))
                processes.append(executor.submit(run_with_app_context, list_lambda_function, uuid, victim, get_client(keyId, secret, session, 'lambda', region)))
                processes.append(executor.submit(run_with_app_context, ebsEnum, uuid, victim, get_client(keyId, secret, session, 'ec2', region)))
                processes.append(executor.submit(run_with_app_context, networks, uuid, victim, get_client(keyId, secret, session, 'ec2', region)))
                processes.append(executor.submit(run_with_app_context, beanStalk, uuid, victim, get_client(keyId, secret, session, 'elasticbeanstalk', region)))
                processes.append(executor.submit(run_with_app_context, ecs, uuid, victim, get_client(keyId, secret, session, 'ecs', region)))
                processes.append(executor.submit(run_with_app_context, eks, uuid, victim, get_client(keyId, secret, session, 'eks', region)))
                processes.append(executor.submit(run_with_app_context, ecr, uuid, victim, get_client(keyId, secret, session, 'ecr', region)))
                processes.append(executor.submit(run_with_app_context, storageGateway, uuid, victim, get_client(keyId, secret, session, 'storagegateway', region)))
                processes.append(executor.submit(run_with_app_context, efsEnum, uuid, victim, get_client(keyId, secret, session, 'efs', region)))
        for task in as_completed(processes):
            task.result()

        p1.join()
        p2.join()
        p3.join()
        p4.join()

        victimA = awsIAMVictims.query.filter_by(uuid=uuid, victim=victim, userId=userId).first()
        victimA.enumStatus = "completed"
        db.session.commit()
