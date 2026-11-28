package dev.aegis.controlplane.security;

import dev.aegis.controlplane.config.AegisProperties;
import dev.aegis.controlplane.domain.UserAccount;
import java.time.Instant;
import java.util.List;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;

@Service
public class TokenService {

    public record IssuedToken(String token, Instant expiresAt) {}

    private final JwtEncoder encoder;
    private final AegisProperties props;

    public TokenService(JwtEncoder encoder, AegisProperties props) {
        this.encoder = encoder;
        this.props = props;
    }

    public IssuedToken issue(UserAccount user) {
        Instant now = Instant.now();
        Instant exp = now.plus(props.jwt().ttl());
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(props.jwt().issuer())
                .subject(user.getUsername())
                .issuedAt(now)
                .expiresAt(exp)
                .claim("roles", List.of(user.getRole().name()))
                .claim("tenant", user.getTenant().getName())
                .build();
        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256).build();
        String token = encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
        return new IssuedToken(token, exp);
    }
}
