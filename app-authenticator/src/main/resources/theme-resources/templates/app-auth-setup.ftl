<#import "template.ftl" as layout>
<@layout.registrationLayout; section>
    <#if section = "header">
        ${msg("appConfigTitle")}
    <#elseif section = "form">
        <form id="kc-app-authentication" onsubmit="if (this.elements.confirm) this.elements.confirm.disabled = true; return true;" class="${properties.kcFormClass!}" style="row-gap: 0.75rem;" action="${url.loginAction}" method="post">
					<#-- Link that opens the app on this device, set by the theme, e.g. a universal link with a fallback page. -->
					<#assign appLink = properties.appAuthSetupAppLink!"">
					<#assign hasAppLink = appLink?starts_with("https://")>
					<#if hasAppLink>
							<p>${msg("appAuthSetupOpenAppDescription")}</p>
							<a href="${appLink}#url=${appAuthActionTokenUrl?url('UTF-8')}" target="_blank" rel="noopener"
								class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonBlockClass!} ${properties.kcButtonLargeClass!}">
								${msg("appAuthSetupOpenApp")}
							</a>
					</#if>
					<p>${msg(hasAppLink?then("appAuthSetupOtherDeviceDescription", "appConfigDescription"))}</p>
					<img src="data:image/png;base64, ${appAuthQrCode}" alt="Figure: Barcode" width="100%" style="margin: -0.75rem 0;">
					<div class="${properties.kcFormGroupClass!}">
							<div class="${properties.kcLabelWrapperClass!}">
									<label for="actiontoken" class="${properties.kcLabelClass!}">${msg("appAuthSetupKeyLabel")}</label>
							</div>
							<div class="${properties.kcInputWrapperClass!}" style="display: flex;">
									<input type="text" name="actiontoken" class="${properties.kcInputClass!}" readonly value="${appAuthActionTokenUrl}" />
									<button type="button" onclick="navigator.clipboard.writeText(actiontoken.value);">
											<i class="fa fa-clipboard"></i>
									</button>
							</div>
					</div>
					<#if isAppInitiatedAction??>
							<button type="submit"
									class="${properties.kcButtonClass!} ${properties.kcButtonDefaultClass!} ${properties.kcButtonLargeClass!}"
									name="cancel-aia" value="true" />${msg("doCancel")}
							</button>
					</#if>
					<#if appAuthIsAppRedirect!false>
							<#-- Replaces the setup once the app is registered. Continued by a tap, as Android Chrome blocks
							     the redirect back into the app after a scripted form submission. -->
							<div id="app-setup-done" style="display: none;">
									<p>${msg("appAuthSetupSuccess")}</p>
									<button type="submit" name="confirm" style="margin-top: 0.75rem;"
											class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonBlockClass!} ${properties.kcButtonLargeClass!}">
											${msg("appAuthSetupContinue")}
									</button>
							</div>
					</#if>
        </form>
		<script type="text/javascript">
			const source = new EventSource("${appAuthStatusUrl?no_esc}");
			source.onmessage = (event) => {
				if (event.data !== 'ready' && event.data !== 'error') return;
				source.close();
				const form = document.getElementById('kc-app-authentication');
				// An error is shown by submitting, with a new setup link
				const done = event.data === 'ready' && document.getElementById('app-setup-done');
				if (done) {
					for (const element of form.children) element.style.display = element === done ? '' : 'none';
				} else {
					form.submit();
				}
			}
		</script>
    </#if>
</@layout.registrationLayout>
