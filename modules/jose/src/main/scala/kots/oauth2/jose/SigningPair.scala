package kots.oauth2.jose

import java.math.BigInteger
import java.security.KeyPair
import java.security.interfaces.RSAPublicKey
import java.util.Base64

import kots.oauth2.core.KeyId
import kots.oauth2.core.ParseFailure

/** A private signing key and the public key published for it. */
final case class SigningPair private[jose] (signing: SigningKey, published: Jwk)

object SigningPair {

  def of(signing: SigningKey, published: Jwk): Either[ParseFailure, SigningPair] =
    Either.cond(
      signing.kid == published.kid && signing.alg == published.alg,
      new SigningPair(signing, published),
      ParseFailure("SigningPair", "the published key does not match the signing key")
    )

  def rsa(kid: KeyId, pair: KeyPair): Either[ParseFailure, SigningPair] =
    pair.getPublic match {
      case public: RSAPublicKey =>
        Jwk
          .rsa(kid, Alg.RS256, unsigned(public.getModulus), unsigned(public.getPublicExponent))
          .flatMap(of(SigningKey(kid, Alg.RS256, pair.getPrivate), _))
      case _ => Left(ParseFailure("SigningPair", "the key is not an rsa key"))
    }

  private def unsigned(value: BigInteger): String =
    Base64.getUrlEncoder.withoutPadding.encodeToString(value.toByteArray.dropWhile(_ == 0.toByte))
}
