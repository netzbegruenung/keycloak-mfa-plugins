package netzbegruenung.keycloak.app;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.WriterException;
import com.google.zxing.client.j2se.MatrixToImageWriter;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import netzbegruenung.keycloak.app.actiontoken.ActionTokenUtil;
import netzbegruenung.keycloak.app.actiontoken.AppSetupActionToken;
import netzbegruenung.keycloak.app.credentials.AppCredentialModel;
import netzbegruenung.keycloak.app.rest.StatusResourceProviderFactory;
import org.jboss.logging.Logger;
import org.keycloak.authentication.CredentialRegistrator;
import org.keycloak.authentication.InitiatedActionSupport;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.common.util.Base64;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;

public class AppRequiredAction implements RequiredActionProvider, CredentialRegistrator {

	public static final String PROVIDER_ID = "app-register";

	@Override
	public InitiatedActionSupport initiatedActionSupport() {
		return InitiatedActionSupport.SUPPORTED;
	}

	@Override
	public void evaluateTriggers(RequiredActionContext requiredActionContext) {

	}

	@Override
	public void requiredActionChallenge(RequiredActionContext context) {
		context.challenge(createSetupForm(context).createForm("app-auth-setup.ftl"));
	}

	private LoginFormsProvider createSetupForm(RequiredActionContext context) {
		URI actionTokenUrl = ActionTokenUtil.createActionToken(
			AppSetupActionToken.class,
			context.getAuthenticationSession(),
			context.getSession(),
			context.getRealm(),
			context.getUser(),
			context.getUriInfo()
		);

		return context.form()
			.setAttribute("appAuthQrCode", createQrCode(actionTokenUrl.toString()))
			.setAttribute("appAuthActionTokenUrl", actionTokenUrl.toString())
			.setAttribute("appAuthIsAppRedirect", isAppRedirect(context.getAuthenticationSession()))
			.setAttribute("appAuthStatusUrl", String.format(
				"/realms/%s/%s?%s",
				context.getRealm().getName(),
				StatusResourceProviderFactory.ID,
				context.getActionUrl().getQuery()
			));
	}

	/**
	 * Whether the login ends in a native app (custom scheme redirect). Android Chrome follows such a redirect only after
	 * a tap, not after the scripted submission once the app is registered, see app-auth-setup.ftl.
	 */
	private static boolean isAppRedirect(AuthenticationSessionModel authSession) {
		String redirectUri = authSession.getRedirectUri();
		return redirectUri != null && !redirectUri.startsWith("https://") && !redirectUri.startsWith("http://");
	}

	private String createQrCode(String uri) {
		try {
			int width = 400;
			int height = 400;

			QRCodeWriter writer = new QRCodeWriter();
			final BitMatrix bitMatrix = writer.encode(uri, BarcodeFormat.QR_CODE, width, height);

			ByteArrayOutputStream bos = new ByteArrayOutputStream();
			MatrixToImageWriter.writeToStream(bitMatrix, "png", bos);
			bos.close();

			return Base64.encodeBytes(bos.toByteArray());
		} catch (WriterException | IOException e) {
			throw new RuntimeException(e);
		}
	}

	@Override
	public void processAction(RequiredActionContext context) {
		final AuthenticationSessionModel authSession = context.getAuthenticationSession();

		if (!Boolean.parseBoolean(authSession.getAuthNote("appSetupSuccessful"))) {
			String errorMessage = Boolean.parseBoolean(authSession.getAuthNote("duplicateDeviceId")) ? "appAuthSetupDuplicate" : "appAuthSetupError";
			context.challenge(createSetupForm(context).setError(errorMessage).createForm("app-auth-setup.ftl"));
			return;
		}
		context.success();
	}

	@Override
	public void close() {

	}

	@Override
	public String getCredentialType(KeycloakSession keycloakSession, AuthenticationSessionModel authenticationSessionModel) {
		return AppCredentialModel.TYPE;
	}
}
