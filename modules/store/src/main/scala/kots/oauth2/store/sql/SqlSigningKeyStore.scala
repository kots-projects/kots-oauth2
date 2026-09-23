package kots.oauth2.store.sql

import java.security.KeyFactory
import java.security.spec.PKCS8EncodedKeySpec
import java.time.Instant
import java.util.Base64

import cats.effect.kernel.MonadCancelThrow
import cats.syntax.all._

import kots.data.Database
import kots.data.Decoder
import kots.data.Session
import kots.oauth2.core.Clock
import kots.oauth2.core.KeyId
import kots.oauth2.core.ParseFailure
import kots.oauth2.jose.Jwks
import kots.oauth2.jose.Kty
import kots.oauth2.jose.SigningKey
import kots.oauth2.jose.SigningPair
import kots.oauth2.store.KeySeal
import kots.oauth2.store.SigningKeyStore
import kots.oauth2.store.sql.Sql._

final class SqlSigningKeyStore[F[_]: MonadCancelThrow] private (
    database: Database[F],
    clock: Clock[F],
    seal: KeySeal[F]
) extends SigningKeyStore[F] {

  def add(pair: SigningPair): F[Unit] = database.transaction.use(insert(_, pair))

  def current: F[Option[SigningKey]] =
    database.session
      .use(rows(_, sql"WHERE retired_until IS NULL ORDER BY seq DESC LIMIT 1"))
      .flatMap(_.headOption.traverse(opened))
      .map(_.map(_.signing))

  def retire(kid: KeyId, until: Instant): F[Unit] = database.session.use(retireRows(_, kid, until))

  def rotate(next: SigningPair, until: Instant): F[Option[KeyId]] = database.transaction.use { transaction =>
    for {
      previous <- transaction.query(
        sql"SELECT kid FROM signing_keys WHERE retired_until IS NULL ORDER BY seq DESC LIMIT 1"
      )(Decoder[String])
      retired <- previous.headOption.traverse(raw => required(KeyId.from(raw)))
      _ <- retired.traverse_(retireRows(transaction, _, until))
      _ <- insert(transaction, next)
    } yield retired.filterNot(_ == next.signing.kid)
  }

  def jwks: F[Jwks] =
    clock.instant.flatMap { now =>
      database.session
        .use(
          _.query(
            sql"SELECT kid, alg, params FROM signing_keys WHERE retired_until IS NULL OR retired_until > ${moment(now)} ORDER BY seq"
          )(KeyRows.Row)
        )
        .flatMap(found => required(found.traverse(KeyRows.parsed)))
        .map(Jwks(_))
    }

  def sweep: F[Int] =
    clock.instant.flatMap { now =>
      database.session.use(
        _.execute(
          sql"DELETE FROM signing_keys WHERE retired_until IS NOT NULL AND retired_until <= ${moment(now)}"
        )
          .map(_.toInt)
      )
    }

  private def retireRows(session: Session[F], kid: KeyId, until: Instant): F[Unit] =
    session
      .execute(
        sql"UPDATE signing_keys SET retired_until = ${moment(until)} WHERE kid = ${param(kid.value)}"
      )
      .void

  private def insert(session: Session[F], pair: SigningPair): F[Unit] =
    for {
      _ <- session.execute(sql"DELETE FROM signing_keys WHERE kid = ${param(pair.signing.kid.value)}")
      stored <- seal.seal(pair.signing.key.getEncoded)
      _ <- session.execute(
        sql"INSERT INTO signing_keys(kid, alg, params, private_key, retired_until) ${values(
            param(pair.signing.kid.value),
            param(pair.signing.alg.value),
            param(KeyRows.encode(pair.published)),
            param(Base64.getEncoder.encodeToString(stored)),
            param(Option.empty[java.time.LocalDateTime])
          )}"
      )
    } yield ()

  private def rows(
      session: Session[F],
      suffix: kots.data.Fragment
  ): F[List[(String, String, String, String)]] =
    session.query(sql"SELECT kid, alg, params, private_key FROM signing_keys $suffix")(SqlSigningKeyStore.Row)

  private def opened(row: (String, String, String, String)): F[SigningPair] = {
    val (kid, alg, params, stored) = row
    for {
      published <- required(KeyRows.parsed((kid, alg, params)))
      plain <- seal.open(Base64.getDecoder.decode(stored))
      key <- required(SqlSigningKeyStore.privateKey(published.kty, plain))
      pair <- required(SigningPair.of(SigningKey(published.kid, published.alg, key), published))
    } yield pair
  }
}

object SqlSigningKeyStore {

  private val Row: Decoder[(String, String, String, String)] =
    (Decoder[String], Decoder[String], Decoder[String], Decoder[String]).tupled

  private def privateKey(kty: Kty, plain: Array[Byte]): Either[ParseFailure, java.security.PrivateKey] =
    try Right(KeyFactory.getInstance(algorithm(kty)).generatePrivate(new PKCS8EncodedKeySpec(plain)))
    catch {
      case _: java.security.GeneralSecurityException =>
        Left(ParseFailure("SigningKey", "the stored private key cannot be read"))
    }

  private def algorithm(kty: Kty): String =
    kty match {
      case Kty.Rsa => "RSA"
      case Kty.Ec  => "EC"
      case Kty.Okp => "Ed25519"
    }

  def create[F[_]: MonadCancelThrow](
      database: Database[F],
      clock: Clock[F]
  ): Either[String, F[SqlSigningKeyStore[F]]] =
    sealedBy(database, clock, KeySeal.plain[F])

  def sealedBy[F[_]: MonadCancelThrow](
      database: Database[F],
      clock: Clock[F],
      seal: KeySeal[F]
  ): Either[String, F[SqlSigningKeyStore[F]]] =
    Schema.applied(database, new SqlSigningKeyStore(database, clock, seal))
}
