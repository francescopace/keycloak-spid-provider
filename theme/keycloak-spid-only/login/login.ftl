<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<#-- IdpUsernamePasswordForm disables registration during first-broker-login.
     The flag alone can also be set by an ordinary browser login. -->
<#assign linking = (registrationDisabled!false) && realm.password
    && url.loginAction?keep_before("?")?ends_with("/login-actions/first-broker-login")>
<@layout.registrationLayout displayMessage=(!linking || !messagesPerField.existsError("username", "password")); section>
    <#if section == "header">
        ${msg(linking?then("confirmLinkIdpTitle", "spidTitle"))}
    <#elseif section == "form">
        <#if linking>
            <form id="kc-form-login" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post">
                <#if !usernameHidden??>
                    <@field.input name="username" label=msg("username") value=login.username!''
                        autocomplete="username" error="" />
                </#if>
                <@field.password name="password" label=msg("password") autocomplete="current-password"
                    autofocus=true error=messagesPerField.getFirstError("username", "password") />
                <@buttons.loginButton />
            </form>
        </#if>
        <#-- An account with no password can prove ownership through a different SPID provider.
             Keycloak filters the provider being linked out of social.providers. -->
        <#assign providers = ((social.providers)![])?filter(p -> (p.providerId == "saml-spid" || p.providerId == "spid") && p.loginUrl?has_content)>
        <#if providers?has_content>
            <#-- Only bundled logo names may be used in an image URL. -->
            <#assign logos = ["arubaid", "etnaid", "infocamereid", "infocertid", "intesigroup",
                              "lepidaid", "namirialid",
                              "posteid", "sielteid", "spiditalia", "teamsystemid", "timid"]>
            <p>${msg("spidInstructions")}</p>
            <details class="spid-access">
                <summary class="button-spid">
                    <img src="${url.resourcesPath}/img/spid-ico-circle-bb.svg" alt="" width="29" height="29">
                    <span>${msg("spidLogin")}</span>
                </summary>
                <ul id="spid-providers">
                    <#list providers as p>
                        <#assign name = p.displayName?has_content?then(p.displayName, p.alias)>
                        <#assign logo = p.alias?lower_case?replace(" ", "")>
                        <#if logo == "intesigroupid"><#assign logo = "intesigroup"></#if>
                        <#if logo == "spiditaliaid"><#assign logo = "spiditalia"></#if>
                        <li>
                            <a href="${p.loginUrl}" id="social-${p.alias}" data-once-link>
                                <#if logos?seq_contains(logo)>
                                    <img src="${url.resourcesPath}/img/spid-idp-${logo}.svg" alt="${name}">
                                <#elseif logo == "spidtestidp">
                                    <img src="${url.resourcesPath}/img/spid-idp-test.svg" alt="" width="28" height="28">
                                    SPID SAML Check
                                <#else>
                                    ${name}
                                </#if>
                            </a>
                        </li>
                    </#list>
                </ul>
            </details>
            <script type="module" src="${url.resourcesPath}/js/spid-providers.js"></script>
        <#elseif !linking>
            <p role="status">${msg("spidUnavailable")}</p>
        </#if>
        <div class="spid-info-links">
            <a href="https://www.spid.gov.it/">${msg("spidInfo")}</a>
            <a href="https://www.spid.gov.it/cos-e-spid/come-attivare-spid/">${msg("spidActivate")}</a>
            <a href="https://www.spid.gov.it/ottieni-assistenza-dagli-identity-provider/">${msg("spidHelp")}</a>
        </div>
        <img class="spid-logo" src="${url.resourcesPath}/img/spid-agid-logo-lb.png" alt="SPID – AgID">
    </#if>
</@layout.registrationLayout>
