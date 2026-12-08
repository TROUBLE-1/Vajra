function getSignInLogData() {
    // Show the loading indicator
    document.getElementById("signinlog-loading").style.display = "block";
    // Create a new XHR object
    var xhr = new XMLHttpRequest();

    // Open a GET request to the specified URL
    var url = document.getElementById("signInLogUrl").value

    xhr.open("GET", url);

    // Set the response type to JSON
    xhr.responseType = "json";
    
    // Send the request
    xhr.send();

    // Wait for the response to arrive
    xhr.onreadystatechange = function() {
      if (xhr.readyState === 4) {
        // Hide the loading indicator
        document.getElementById("signinlog-loading").style.display = "none";

        if (xhr.status === 200) {
          // Get the JSON data from the response
          var data = xhr.response;

          // Get the table element
          var table = document.getElementById("signlogs-dataTable");

          // Clear the table of any existing rows
          while (table.rows.length > 1) {
            table.deleteRow(1);
          }

          // Iterate over the data and add a row for each item
          for (var i = 0; i < data.length; i++) {
            // Create a new row

            var row = table.insertRow();
                // Insert cells for each piece of data
                var createdDateTimeCell = row.insertCell();
                var userDisplayNameCell = row.insertCell();
                var userPrincipalNameCell = row.insertCell();
                var appDisplayNameCell = row.insertCell();
                var ipAddressCell = row.insertCell();
                var clientAppUsedCell = row.insertCell();
                var correlationIdCell = row.insertCell();
                var conditionalAccessStatusCell = row.insertCell();
                var isInteractiveCell = row.insertCell();
                var riskDetailCell = row.insertCell();
                var riskLevelAggregatedCell = row.insertCell();
                var riskLevelDuringSignInCell = row.insertCell();
                var riskStateCell = row.insertCell();
                var resourceDisplayNameCell = row.insertCell();
                var statusCell = row.insertCell();
                var locationCell = row.insertCell();
                var idCell = row.insertCell();

                
                // Populate the cells with data
                idCell.innerHTML = data[i].id;
                var date = new Date(data[i].createdDateTime);
                var options = {year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric'};
                createdDateTimeCell.innerHTML = date.toLocaleString('en-US', options);
                userDisplayNameCell.innerHTML = data[i].userDisplayName;
                userPrincipalNameCell.innerHTML = data[i].userPrincipalName;
                appDisplayNameCell.innerHTML = data[i].appDisplayName;
                ipAddressCell.innerHTML = data[i].ipAddress;
                clientAppUsedCell.innerHTML = data[i].clientAppUsed;
                correlationIdCell.innerHTML = data[i].correlationId;
                conditionalAccessStatusCell.innerHTML = data[i].conditionalAccessStatus;
                isInteractiveCell.innerHTML = data[i].isInteractive;
                riskDetailCell.innerHTML = data[i].riskDetail;
                riskLevelAggregatedCell.innerHTML = data[i].riskLevelAggregated;
                riskLevelDuringSignInCell.innerHTML = data[i].riskLevelDuringSignIn;
                riskStateCell.innerHTML = data[i].riskState;
                resourceDisplayNameCell.innerHTML = data[i].resourceDisplayName;
                statusCell.innerHTML = 'errorCode: ' + data[i].status.errorCode;
                locationCell.innerHTML = data[i].location.city + ', ' + data[i].location.state;
          }
        } else {
          // Show an error message
          alert("An error occurred while loading the data. Please try again later.");
        }
      }
    };
  }

  // Get the button element
  var button = document.getElementById("getSignInLog_DataButton");

  // Add a click event listener to the button
  button.addEventListener("click", getSignInLogData);


  //-------------------------------- Sign In End ------------------------------------

  function getNonInterUserData() {
    // Show the loading indicator
    document.getElementById("nonInterUser-loading").style.display = "block";
    // Create a new XHR object
    var xhr = new XMLHttpRequest();

    // Open a GET request to the specified URL
    var url = document.getElementById("getNonInterUserUrl").value

    xhr.open("GET", url);

    // Set the response type to JSON
    xhr.responseType = "json";
    
    // Send the request
    xhr.send();

    // Wait for the response to arrive
    xhr.onreadystatechange = function() {
      if (xhr.readyState === 4) {
        // Hide the loading indicator
        document.getElementById("nonInterUser-loading").style.display = "none";

        if (xhr.status === 200) {
          // Get the JSON data from the response
          var data = xhr.response;

          // Get the table element
          var table = document.getElementById("nonInterUser-dataTable");

          // Clear the table of any existing rows
          while (table.rows.length > 1) {
            table.deleteRow(1);
          }

          // Iterate over the data and add a row for each item
          for (var i = 0; i < data.length; i++) {
            // Create a new row
            var row = table.insertRow();
                // Insert cells for each piece of data
            var signInCountCell = row.insertCell();
            var aggregationDateTimeCell = row.insertCell();
            var createdDateTimeCell = row.insertCell();
            var userDisplayNameCell = row.insertCell();
            var userPrincipalNameCell = row.insertCell();
            var appDisplayNameCell = row.insertCell();
            var ipAddressCell = row.insertCell();
            var clientAppUsedCell = row.insertCell();
            var correlationIdCell = row.insertCell();
            var conditionalAccessStatusCell = row.insertCell();
            var isInteractiveCell = row.insertCell();
            var riskDetailCell = row.insertCell();
            var riskLevelAggregatedCell = row.insertCell();
            var riskLevelDuringSignInCell = row.insertCell();
            var riskStateCell = row.insertCell();
            var resourceDisplayNameCell = row.insertCell();
            var statusCell = row.insertCell();
            var locationCell = row.insertCell();
            var idCell = row.insertCell();

            var options = {year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric'};
            // Populate the cells with data
            signInCountCell.innerHTML = data[i].signInCount;
            var date = new Date(data[i].aggregationDateTime);
            aggregationDateTimeCell.innerHTML = date.toLocaleString('en-US', options);
            idCell.innerHTML = data[i].id;
            var date = new Date(data[i].createdDateTime);
            createdDateTimeCell.innerHTML = date.toLocaleString('en-US', options);
            userDisplayNameCell.innerHTML = data.userDisplayName;
            userPrincipalNameCell.innerHTML = data[i].userPrincipalName;
            appDisplayNameCell.innerHTML = data[i].appDisplayName;
            ipAddressCell.innerHTML = data[i].ipAddress;
            clientAppUsedCell.innerHTML = data[i].clientAppUsed;
            correlationIdCell.innerHTML = data[i].correlationId;
            conditionalAccessStatusCell.innerHTML = data[i].conditionalAccessStatus;
            isInteractiveCell.innerHTML = data[i].isInteractive;
            riskDetailCell.innerHTML = data[i].riskDetail;
            riskLevelAggregatedCell.innerHTML = data[i].riskLevelAggregated;
            riskLevelDuringSignInCell.innerHTML = data[i].riskLevelDuringSignIn;
            riskStateCell.innerHTML = data[i].riskState;
            resourceDisplayNameCell.innerHTML = data[i].resourceDisplayName;
            statusCell.innerHTML = 'errorCode: ' + data[i].status.errorCode;
            locationCell.innerHTML = data[i].location.city + ', ' + data[i].location.state;
          }
        } else {
          // Show an error message
          alert("An error occurred while loading the data. Please try again later.");
        }
      }
    };
  }

  // Get the button element
  var button = document.getElementById("getNonInterUser_DataButton");

  // Add a click event listener to the button
  button.addEventListener("click", getNonInterUserData);



//-------------------------------- Non interactive Sign In End ------------------------------------



//-------------------------------- Directory Log starts ------------------------------------

function getdirectoryAuditData() {
    // Show the loading indicator
    document.getElementById("directoryAudit-loading").style.display = "block";
    // Create a new XHR object
    var xhr = new XMLHttpRequest();

    // Open a GET request to the specified URL
    var url = document.getElementById("getdirectoryAuditUrl").value

    xhr.open("GET", url);

    // Set the response type to JSON
    xhr.responseType = "json";
    
    // Send the request
    xhr.send();

    // Wait for the response to arrive
    xhr.onreadystatechange = function() {
      if (xhr.readyState === 4) {
        // Hide the loading indicator
        document.getElementById("directoryAudit-loading").style.display = "none";

        if (xhr.status === 200) {
          // Get the JSON data from the response
          var data = xhr.response;

          // Get the table element
          var table = document.getElementById("directoryAudit-dataTable");

          // Clear the table of any existing rows
          while (table.rows.length > 1) {
            table.deleteRow(1);
          }
          // Iterate over the data and add a row for each item
          for (var i = 0; i < data.length; i++) {
            // Create a new row
            var row = table.insertRow();
            // Insert cells for each piece of data
           
            var activityDisplayNameCell = row.insertCell();
            var activityDateTimeCell = row.insertCell();
            var categoryCell = row.insertCell();
            var correlationIdCell = row.insertCell();
            var resultCell = row.insertCell();
            var resultReasonCell = row.insertCell();
            var loggedByServiceCell = row.insertCell();
            var operationTypeCell = row.insertCell();
            var additionalDetailsCell = row.insertCell();
            var idCell = row.insertCell();

            idCell.innerHTML = data[i].id;
            categoryCell.innerHTML = data[i].category;
            correlationIdCell.innerHTML = data[i].correlationId;
            resultCell.innerHTML = data[i].result;
            resultReasonCell.innerHTML = data[i].resultReason;
            activityDisplayNameCell.innerHTML = data[i].activityDisplayName;

            var date = new Date(data[i].activityDateTime);
            var options = {year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric'};
            activityDateTimeCell.innerHTML = date.toLocaleString('en-US', options);
            loggedByServiceCell.innerHTML = data[i].loggedByService;
            operationTypeCell.innerHTML = data[i].operationType;
            for (var j = 0; j < data[i].additionalDetails.length; j++) {
                var key = data[i].additionalDetails[j].key;
                var value = data[i].additionalDetails[j].value;
                additionalDetailsCell.innerHTML += key + ": " + value + "<br>";
            }
          }
        } else {
          // Show an error message
          alert("An error occurred while loading the data. Please try again later.");
        }
      }
    };
  }

  // Get the button element
  var button = document.getElementById("getdirectoryAudit_DataButton");

  // Add a click event listener to the button
  button.addEventListener("click", getdirectoryAuditData);

//----------------------------Directory Logs Ends -------------------------------




//---------------------------Service principal logs start------------------------


  function getserviceprincipalData() {
    // Show the loading indicator
    document.getElementById("serviceprincipal-loading").style.display = "block";
    // Create a new XHR object
    var xhr = new XMLHttpRequest();

    // Open a GET request to the specified URL
    var url = document.getElementById("getserviceprincipalUrl").value

    xhr.open("GET", url);

    // Set the response type to JSON
    xhr.responseType = "json";
    
    // Send the request
    xhr.send();

    // Wait for the response to arrive
    xhr.onreadystatechange = function() {
      if (xhr.readyState === 4) {
        // Hide the loading indicator
        document.getElementById("serviceprincipal-loading").style.display = "none";

        if (xhr.status === 200) {
          // Get the JSON data from the response
          var data = xhr.response;

          // Get the table element
          var table = document.getElementById("serviceprincipal-dataTable");

          // Clear the table of any existing rows
          while (table.rows.length > 1) {
            table.deleteRow(1);
          }
          // Iterate over the data and add a row for each item
          for (var i = 0; i < data.length; i++) {
            // Create a new row
            var row = table.insertRow();
            // Insert cells for each piece of data
            var createdDateTimeCell = row.insertCell();
            var signInCountCell = row.insertCell();
            var appDisplayNameCell = row.insertCell();
            var aggregationDateTimeCell = row.insertCell();
            var userDisplayNameCell = row.insertCell();
            var userPrincipalNameCell = row.insertCell();
            var userIdCell = row.insertCell();
            var appIdCell = row.insertCell();
            var ipAddressCell = row.insertCell();
            var locationCell = row.insertCell();
            var ipAddressFromResourceProviderCell = row.insertCell();
            var clientAppUsedCell = row.insertCell();
            var userAgentCell = row.insertCell();
            var correlationIdCell = row.insertCell();
            var conditionalAccessStatusCell = row.insertCell();
            var originalRequestIdCell = row.insertCell();
            var isInteractiveCell = row.insertCell();
            var tokenIssuerNameCell = row.insertCell();
            var tokenIssuerTypeCell = row.insertCell();
            var clientCredentialTypeCell = row.insertCell();
            var processingTimeInMillisecondsCell = row.insertCell();
            var riskDetailCell = row.insertCell();
            var riskLevelAggregatedCell = row.insertCell();
            var riskLevelDuringSignInCell = row.insertCell();
            var riskStateCell = row.insertCell();
            var resourceDisplayNameCell = row.insertCell();
            var resourceIdCell = row.insertCell();
            var resourceTenantIdCell = row.insertCell();
            var homeTenantIdCell = row.insertCell();
            var tenantIdCell = row.insertCell();
            var homeTenantNameCell = row.insertCell();
            var authenticationRequirementCell = row.insertCell();
            var alternateSignInNameCell = row.insertCell();
            var signInIdentifierCell = row.insertCell();
            var signInIdentifierTypeCell = row.insertCell();
            var servicePrincipalNameCell = row.insertCell();
            var servicePrincipalIdCell = row.insertCell();
            var federatedCredentialIdCell = row.insertCell();
            var userTypeCell = row.insertCell();
            var flaggedForReviewCell = row.insertCell();
            var isTenantRestrictedCell = row.insertCell();
            var autonomousSystemNumberCell = row.insertCell();
            var crossTenantAccessTypeCell = row.insertCell();
            var servicePrincipalCredentialKeyIdCell = row.insertCell();
            var servicePrincipalCredentialThumbprintCell = row.insertCell();
            var ssoExtensionVersionCell = row.insertCell();
            var uniqueTokenIdentifierCell = row.insertCell();
            var incomingTokenTypeCell = row.insertCell();
            var authenticationProtocolCell = row.insertCell();
            var appServicePrincipalIdCell = row.insertCell();
            var resourceServicePrincipalIdCell = row.insertCell();
            var rngcStatusCell = row.insertCell();
            var idCell = row.insertCell();

            createdDateTimeCell.innerHTML = data[i].createdDateTime;
            signInCountCell.innerHTML = data[i].signInCount;
            aggregationDateTimeCell.innerHTML = data[i].aggregationDateTime;
            userDisplayNameCell.innerHTML = data[i].userDisplayName;
            userPrincipalNameCell.innerHTML = data[i].userPrincipalName;
            userIdCell.innerHTML = data[i].userId;
            appIdCell.innerHTML = data[i].appId;
            appDisplayNameCell.innerHTML = data[i].appDisplayName;
            ipAddressCell.innerHTML = data[i].ipAddress;
            locationCell.innerHTML = data[i].location.city + ', ' + data[i].location.state;
            ipAddressFromResourceProviderCell.innerHTML = data[i].ipAddressFromResourceProvider;
            clientAppUsedCell.innerHTML = data[i].clientAppUsed;
            userAgentCell.innerHTML = data[i].userAgent;
            correlationIdCell.innerHTML = data[i].correlationId;
            conditionalAccessStatusCell.innerHTML = data[i].conditionalAccessStatus;
            originalRequestIdCell.innerHTML = data[i].originalRequestId;
            isInteractiveCell.innerHTML = data[i].isInteractive;
            tokenIssuerNameCell.innerHTML = data[i].tokenIssuerName;
            tokenIssuerTypeCell.innerHTML = data[i].tokenIssuerType;
            clientCredentialTypeCell.innerHTML = data[i].clientCredentialType;
            processingTimeInMillisecondsCell.innerHTML = data[i].processingTimeInMilliseconds;
            riskDetailCell.innerHTML = data[i].riskDetail;
            riskLevelAggregatedCell.innerHTML = data[i].riskLevelAggregated;
            riskLevelDuringSignInCell.innerHTML = data[i].riskLevelDuringSignIn;
            riskStateCell.innerHTML = data[i].riskState;
            resourceDisplayNameCell.innerHTML = data[i].resourceDisplayName;
            resourceIdCell.innerHTML = data[i].resourceId;
            resourceTenantIdCell.innerHTML = data[i].resourceTenantId;
            homeTenantIdCell.innerHTML = data[i].homeTenantId;
            tenantIdCell.innerHTML = data[i].tenantId;
            homeTenantNameCell.innerHTML = data[i].homeTenantName;
            authenticationRequirementCell.innerHTML = data[i].authenticationRequirement;
            alternateSignInNameCell.innerHTML = data[i].alternateSignInName;
            signInIdentifierCell.innerHTML = data[i].signInIdentifier;
            signInIdentifierTypeCell.innerHTML = data[i].signInIdentifierType;
            servicePrincipalNameCell.innerHTML = data[i].servicePrincipalName;
            servicePrincipalIdCell.innerHTML = data[i].servicePrincipalId;
            federatedCredentialIdCell.innerHTML = data[i].federatedCredentialId;
            userTypeCell.innerHTML = data[i].userType;
            flaggedForReviewCell.innerHTML = data[i].flaggedForReview;
            isTenantRestrictedCell.innerHTML = data[i].isTenantRestricted;
            autonomousSystemNumberCell.innerHTML = data[i].autonomousSystemNumber;
            crossTenantAccessTypeCell.innerHTML = data[i].crossTenantAccessType;
            servicePrincipalCredentialKeyIdCell.innerHTML = data[i].servicePrincipalCredentialKeyId;
            servicePrincipalCredentialThumbprintCell.innerHTML = data[i].servicePrincipalCredentialThumbprint;
            ssoExtensionVersionCell.innerHTML = data[i].ssoExtensionVersion;
            uniqueTokenIdentifierCell.innerHTML = data[i].uniqueTokenIdentifier;
            incomingTokenTypeCell.innerHTML = data[i].incomingTokenType;
            authenticationProtocolCell.innerHTML = data[i].authenticationProtocol;
            appServicePrincipalIdCell.innerHTML = data[i].appServicePrincipalId;
            resourceServicePrincipalIdCell.innerHTML = data[i].resourceServicePrincipalId;
            rngcStatusCell.innerHTML = data[i].rngcStatus;
            idCell.innerHTML = data[i].id;

          }
        } else {
          // Show an error message
          alert("An error occurred while loading the data. Please try again later.");
        }
      }
    };
  }

  // Get the button element
  var button = document.getElementById("getserviceprincipal_DataButton");

  // Add a click event listener to the button
  button.addEventListener("click", getserviceprincipalData);  