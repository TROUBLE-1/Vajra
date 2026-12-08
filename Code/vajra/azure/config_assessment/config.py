import requests, json, concurrent.futures, datetime
from azure.identity import ClientSecretCredential





graph_url = "https://graph.microsoft.com/v1.0"

#Ensure that 'Multi-Factor Auth Status' is 'Enabled' for all Privileged Users
def check1_1(access_token):
    check_no = 1.1
    title = "Ensure that 'Multi-Factor Auth Status' is 'Enabled' for all Privileged Users"
    # Define a function to check roles for a user
    def check_roles(user):
        Id = user["id"]
        response = requests.get(f"{graph_url}/roleManagement/directory/roleAssignments?$filter=principalId eq '{Id}'", headers=headers).json()
        if response["value"]:
            return user["userPrincipalName"]
        else:
            return None

    # Set the headers for the API request
    headers = {
        "Authorization": "Bearer " + access_token,
        "Content-Type": "application/json"
    }

    # Get a list of all users in the tenant
    users_url = graph_url + "/users"
    users_response = requests.get(users_url, headers=headers)
    users_data = json.loads(users_response.text)

    # Loop through each user and check if they have any roles assigned
    array1 = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=40) as executor:
        
        futures = [executor.submit(check_roles, user) for user in users_data["value"]]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                array1.append(result)

    # Get a list of all groups that have some roles assigned
    groups_url = graph_url + "/groups"
    groups = requests.get(groups_url, headers=headers)

    groups_list = []
    for group in groups.json()["value"]:
        group_id = group["id"]
        role_assignments_url = graph_url + f"/roleManagement/directory/roleAssignments?$filter=principalId eq '{group_id}'"
        role_assignments_data = requests.get(role_assignments_url, headers=headers).json()
        if role_assignments_data["value"] != []:
            for role_assignment in role_assignments_data["value"]:
                role_definition_id = role_assignment["roleDefinitionId"]
                groups_list.append({group_id:role_definition_id})
        
    # Define a function to get members of a group
    def get_group_members(group):
        group_id = list(group.keys())[0]
        members_url = graph_url + "/groups/" + group_id + "/members"
        members_response = requests.get(members_url, headers=headers)
        members_data = json.loads(members_response.text)
        member_ids = []
        for member in members_data["value"]:
            member_ids.append(member["userPrincipalName"])
        return member_ids

    array2 = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=40) as executor:
        futures = [executor.submit(get_group_members, g) for g in groups_list]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            array2.extend(result)

    # Merge the two arrays and remove duplicates
    merged_array = list(set(array1 + array2))

    reports = requests.get("https://graph.microsoft.com/beta/reports/credentialUserRegistrationDetails", headers=headers)
    nonMfaUsers = []
    outputs = []
    for report in reports.json()["value"]:
        id = report["userPrincipalName"]
        userPrincipalName = report["userPrincipalName"]
        isMfaRegistered = report["isMfaRegistered"]
        if id in merged_array:
            if isMfaRegistered == False:
                nonMfaUsers.append(userPrincipalName)
                results = f"User {userPrincipalName} doen't have MFA configured"
                outputs.append({"check_no":check_no, "title":title, "results":results, "compliant":False})
            else:
                results = f"User {userPrincipalName} have MFA configured"
                outputs.append({"check_no":check_no, "title":title, "results":results, "compliant":True})

    return outputs

#Ensure that 'Multi-Factor Auth Status' is 'Enabled' for all Non-Privileged Users
def check1_2(access_token):
    check_no = 1.2
    title = "Ensure that 'Multi-Factor Auth Status' is 'Enabled' for all Non-Privileged Users"
    # Define a function to check roles for a user
    def check_roles(user):
        Id = user["id"]
        response = requests.get(f"{graph_url}/roleManagement/directory/roleAssignments?$filter=principalId eq '{Id}'", headers=headers).json()
        if response["value"] == []:
            return user["userPrincipalName"]
        else:
            return None

    # Set the headers for the API request
    headers = {
        "Authorization": "Bearer " + access_token,
        "Content-Type": "application/json"
    }

    # Get a list of all users in the tenant
    users_url = graph_url + "/users"
    users_response = requests.get(users_url, headers=headers)
    users_data = json.loads(users_response.text)

    # Loop through each user and check if they have any roles assigned
    array1 = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=40) as executor:
        
        futures = [executor.submit(check_roles, user) for user in users_data["value"]]
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                array1.append(result)


    reports = requests.get("https://graph.microsoft.com/beta/reports/credentialUserRegistrationDetails", headers=headers)
    nonMfaUsers = []
    outputs = []
    for report in reports.json()["value"]:
        id = report["userPrincipalName"]
        userPrincipalName = report["userPrincipalName"]
        isMfaRegistered = report["isMfaRegistered"]
        
        if id in array1:
            if isMfaRegistered == False:
                nonMfaUsers.append(userPrincipalName)
                results = f"User {userPrincipalName} doen't have MFA configured"
                outputs.append({"check_no":check_no, "title":title, "results":results, "compliant":False})
            else:
                results = f"User {userPrincipalName} have MFA configured"
                outputs.append({"check_no":check_no, "title":title, "results":results, "compliant":True})
    

    return outputs

#Ensure guest users are reviewed on a monthly basis
def check1_3(access_token):
    check_no = 1.3
    title = "Ensure guest users are reviewed on a monthly basis"
    def check1_3_thread(user_id, user_name, access_token):
        lastmonth = ((datetime.datetime.utcnow() - datetime.timedelta(days=500)).isoformat() + "Z")

        # Get last sign-in time and roles for a guest user
        user_url = f"https://graph.microsoft.com/beta/auditLogs/signIns?api-version=beta&$filter=(userId eq '{user_id}' and createdDateTime ge {lastmonth})&$top=2&$orderby=createdDateTime desc&source=kds"
        headers = {
            'Authorization': 'Bearer {}'.format(access_token)
        }
        user_response = requests.get(user_url, headers=headers)
        user_data = user_response.json()
        compliant = "tentative"
        response = requests.get(f"{graph_url}/roleManagement/directory/roleAssignments?$filter=principalId eq '{user_id}'", headers=headers).json()
        if response["value"] == []:
            roles = True
        else:
            roles = False
        try:
            if user_data["value"] != []:
                last_sign_in = user_data["value"][0]['createdDateTime']
                results = f"Guest user {user_name} was active in last month ({last_sign_in}), and user's roles assignemnt is {roles}"
            else:
                results = f"Guest user {user_name} was not active in last month, and user's roles assignemnt is {roles}"
                
            return {"check_no":check_no, "title":title, "results":results, "compliant":compliant}
        
        except Exception as e:
            #print(json.dumps(user_data))
            print(user_data["value"])

    # Get list of guest users
    users_url = 'https://graph.microsoft.com/v1.0/users'
    users_params = {
        '$filter': 'userType eq \'Guest\''
    }
    users_headers = {
        'Authorization': 'Bearer {}'.format(access_token)
    }
    users_response = requests.get(users_url, params=users_params, headers=users_headers)
    users_response.raise_for_status()
    users = users_response.json()['value']

    # Use thread pool to retrieve last sign-in time and roles for each guest user
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
        futures = []
        for user in users:
            user_id = user['id']
            user_name = user["userPrincipalName"]
            future = executor.submit(check1_3_thread, user_id, user_name, access_token)
            futures.append(future)

        # Collect results from futures as they become available
        results = []
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                results.append(result)

    return results   
        



def check1_4(access_token):
    # Set the Microsoft Graph API endpoint and version

    # Set the API URL for getting the user password profile

    api_url = "https://main.iam.ad.ext.azure.com/api/PasswordReset/PasswordResetPolicies?getPasswordResetEnabledGroup=false"
    # Make the API request
    response = requests.get(api_url, headers={"Authorization":f"Bearer {access_token}"})
    print(response.text)
    # Check the response status code
    if response.status_code == 200:
        # Get the user password profile from the response
        user_profile = json.loads(response.text)

        # Check if the 'Number of methods required to reset' is set to '2'
        if user_profile['passwordProfile']['passwordResetMethod'] == 'TwoFactorAuthentication':
            return True
        else:
            return False
    else:
        # Return False if the API request fails
        return False


