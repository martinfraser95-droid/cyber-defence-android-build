package shop.cyberdefence.agent;

import org.junit.Test;
import static org.junit.Assert.*;

public class VPNPeerClientErrorMessageTest {
    @Test public void gatewayNotConfiguredExplainsSetupIsPending() {
        String message = VPNPeerClient.requestFailureMessage(503);
        assertTrue(message.contains("still being set up"));
        assertTrue(message.contains("device check-in remains connected"));
    }

    @Test public void temporaryGatewayFailureDoesNotSuggestDeviceCheckInIsBroken() {
        String message = VPNPeerClient.requestFailureMessage(502);
        assertTrue(message.contains("temporarily unavailable"));
        assertTrue(message.contains("device check-in remains connected"));
    }

    @Test public void expiredDeviceCredentialAsksForDashboardReconnect() {
        String message = VPNPeerClient.requestFailureMessage(401);
        assertTrue(message.contains("Reconnect this phone from the dashboard"));
    }

    @Test public void rateLimitSuggestsWaitingBeforeRetry() {
        assertTrue(VPNPeerClient.requestFailureMessage(429).contains("Wait a moment"));
    }

    @Test public void unexpectedFailureRemainsGeneric() {
        assertEquals("VPN service could not complete the request.",
                VPNPeerClient.requestFailureMessage(500));
    }
}
