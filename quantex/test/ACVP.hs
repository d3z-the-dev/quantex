{-# LANGUAGE LambdaCase #-}
{-# LANGUAGE OverloadedStrings #-}

module ACVP (
  KeyGenGroup (..),
  KeyGenCase (..),
  EncapDecapGroup (..),
  EncapsCase (..),
  DecapsCase (..),
  SigKeyGenGroup (..),
  SigKeyGenCase (..),
  SigGenGroup (..),
  SigGenCase (..),
  SigVerGroup (..),
  SigVerCase (..),
  hex,
  keyGenGroups,
  encapDecapGroups,
  sigKeyGenGroups,
  sigGenGroups,
  sigVerGroups,
) where

import Control.Applicative ((<|>))
import Data.Aeson (
  FromJSON (parseJSON),
  Object,
  eitherDecodeFileStrict',
  withObject,
  (.:),
  (.:?),
 )
import Data.Aeson.Key (Key)
import Data.Aeson.Types (Parser, Value, explicitParseField, listParser)
import Data.ByteString (ByteString)
import Errors qualified
import Hex qualified
import Keys qualified
import Labels qualified
import Quantex.Sign.Prehash (PrehashAlgorithm (..))
import Values qualified

newtype Vectors g = Vectors [g]

data KeyGenGroup = KeyGenGroup
  { keyGenSet :: String
  , keyGenCases :: [KeyGenCase]
  }

data KeyGenCase = KeyGenCase
  { keyGenId :: Int
  , keyGenD :: ByteString
  , keyGenZ :: ByteString
  , keyGenEk :: ByteString
  , keyGenDk :: ByteString
  }

data EncapDecapGroup
  = EncapsGroup String [EncapsCase]
  | DecapsGroup String [DecapsCase]
  | UnsupportedGroup String

data EncapsCase = EncapsCase
  { encapsId :: Int
  , encapsEk :: ByteString
  , encapsDk :: ByteString
  , encapsM :: ByteString
  , encapsC :: ByteString
  , encapsK :: ByteString
  }

data DecapsCase = DecapsCase
  { decapsId :: Int
  , decapsDk :: ByteString
  , decapsC :: ByteString
  , decapsK :: ByteString
  }

data SigKeyGenGroup = SigKeyGenGroup
  { sigKeyGenSet :: String
  , sigKeyGenCases :: [SigKeyGenCase]
  }

data SigKeyGenCase = SigKeyGenCase
  { sigKeyGenId :: Int
  , sigKeyGenSeed :: ByteString
  , sigKeyGenPk :: ByteString
  , sigKeyGenSk :: ByteString
  }

data SigGenGroup
  = SigGenGroup String Bool [SigGenCase]
  | PrehashSigGenGroup String Bool PrehashAlgorithm [SigGenCase]
  | UnsupportedSigGenGroup String

data SigGenCase = SigGenCase
  { sigGenId :: Int
  , sigGenMessage :: ByteString
  , sigGenRnd :: Maybe ByteString
  , sigGenSk :: ByteString
  , sigGenContext :: ByteString
  , sigGenSignature :: ByteString
  }

data SigVerGroup
  = SigVerGroup String [SigVerCase]
  | PrehashSigVerGroup String PrehashAlgorithm [SigVerCase]
  | UnsupportedSigVerGroup String

data SigVerCase = SigVerCase
  { sigVerId :: Int
  , sigVerPk :: ByteString
  , sigVerMessage :: ByteString
  , sigVerContext :: ByteString
  , sigVerSignature :: ByteString
  , sigVerPassed :: Bool
  }

hex :: Object -> Key -> Parser ByteString
hex object key = do
  text <- object .: key
  maybe (fail (Errors.hexField <> show key)) pure (Hex.decode text)

hexOptional :: Object -> Key -> Parser (Maybe ByteString)
hexOptional object key = do
  text <- object .:? key
  traverse (maybe (fail (Errors.hexField <> show key)) pure . Hex.decode) text

instance FromJSON g => FromJSON (Vectors g) where
  parseJSON = withObject Labels.vectors $ \object ->
    Vectors <$> object .: Keys.testGroups

instance FromJSON KeyGenGroup where
  parseJSON = withObject Labels.keyGenGroup $ \object ->
    KeyGenGroup
      <$> object .: Keys.parameterSet
      <*> object .: Keys.tests

instance FromJSON KeyGenCase where
  parseJSON = withObject Labels.keyGenCase $ \object ->
    KeyGenCase
      <$> object .: Keys.tcId
      <*> hex object Keys.d
      <*> hex object Keys.z
      <*> hex object Keys.ek
      <*> hex object Keys.dk

instance FromJSON EncapDecapGroup where
  parseJSON = withObject Labels.encapDecapGroup $ \object -> do
    function <- object .: Keys.function
    set <- object .: Keys.parameterSet
    case function :: String of
      f
        | f == Values.encapsulation ->
            EncapsGroup set <$> explicitParseField (listParser parseEncaps) object Keys.tests
        | f == Values.decapsulation ->
            DecapsGroup set <$> explicitParseField (listParser parseDecaps) object Keys.tests
        | otherwise -> pure (UnsupportedGroup function)

parseEncaps :: Value -> Parser EncapsCase
parseEncaps = withObject Labels.encapsCase $ \object ->
  EncapsCase
    <$> object .: Keys.tcId
    <*> hex object Keys.ek
    <*> hex object Keys.dk
    <*> hex object Keys.m
    <*> hex object Keys.c
    <*> hex object Keys.k

parseDecaps :: Value -> Parser DecapsCase
parseDecaps = withObject Labels.decapsCase $ \object ->
  DecapsCase
    <$> object .: Keys.tcId
    <*> hex object Keys.dk
    <*> hex object Keys.c
    <*> hex object Keys.k

instance FromJSON SigKeyGenGroup where
  parseJSON = withObject Labels.sigKeyGenGroup $ \object ->
    SigKeyGenGroup
      <$> object .: Keys.parameterSet
      <*> object .: Keys.tests

instance FromJSON SigKeyGenCase where
  parseJSON = withObject Labels.sigKeyGenCase $ \object ->
    SigKeyGenCase
      <$> object .: Keys.tcId
      <*> (hex object Keys.seed <|> segmented object)
      <*> hex object Keys.pk
      <*> hex object Keys.sk

segmented :: Object -> Parser ByteString
segmented object = do
  skSeed <- hex object Keys.skSeed
  skPrf <- hex object Keys.skPrf
  pkSeed <- hex object Keys.pkSeed
  pure (skSeed <> skPrf <> pkSeed)

data Interface
  = Pure
  | Prehashed PrehashAlgorithm
  | Unsupported String

classify :: Object -> Parser Interface
classify object = do
  interface <- object .: Keys.signatureInterface
  prehash <- object .: Keys.preHash
  case (interface :: String, prehash :: String) of
    (i, p)
      | i == Values.external && p == Values.pureMode -> pure Pure
      | i == Values.external && p == Values.prehashMode -> do
          name <- object .: Keys.hashAlg
          pure (maybe (Unsupported (labelled i p name)) Prehashed (prehashFromName name))
      | otherwise -> pure (Unsupported (interface <> "/" <> prehash))
  where
    labelled i p name = i <> "/" <> p <> "/" <> name

prehashFromName :: String -> Maybe PrehashAlgorithm
prehashFromName name
  | name == Values.sha2_224 = Just SHA2_224
  | name == Values.sha2_256 = Just SHA2_256
  | name == Values.sha2_384 = Just SHA2_384
  | name == Values.sha2_512 = Just SHA2_512
  | name == Values.sha2_512_224 = Just SHA2_512_224
  | name == Values.sha2_512_256 = Just SHA2_512_256
  | name == Values.sha3_224 = Just SHA3_224
  | name == Values.sha3_256 = Just SHA3_256
  | name == Values.sha3_384 = Just SHA3_384
  | name == Values.sha3_512 = Just SHA3_512
  | name == Values.shake_128 = Just SHAKE_128
  | name == Values.shake_256 = Just SHAKE_256
  | otherwise = Nothing

instance FromJSON SigGenGroup where
  parseJSON = withObject Labels.sigGenGroup $ \object ->
    classify object >>= \case
      Unsupported label -> pure (UnsupportedSigGenGroup label)
      Pure ->
        SigGenGroup
          <$> object .: Keys.parameterSet
          <*> object .: Keys.deterministic
          <*> explicitParseField (listParser parseSigGen) object Keys.tests
      Prehashed algorithm ->
        PrehashSigGenGroup
          <$> object .: Keys.parameterSet
          <*> object .: Keys.deterministic
          <*> pure algorithm
          <*> explicitParseField (listParser parseSigGen) object Keys.tests

parseSigGen :: Value -> Parser SigGenCase
parseSigGen = withObject Labels.sigGenCase $ \object ->
  SigGenCase
    <$> object .: Keys.tcId
    <*> hex object Keys.message
    <*> randomness object
    <*> hex object Keys.sk
    <*> hex object Keys.context
    <*> hex object Keys.signature

randomness :: Object -> Parser (Maybe ByteString)
randomness object = do
  rnd <- hexOptional object Keys.rnd
  extra <- hexOptional object Keys.additionalRandomness
  pure (rnd <|> extra)

instance FromJSON SigVerGroup where
  parseJSON = withObject Labels.sigVerGroup $ \object ->
    classify object >>= \case
      Unsupported label -> pure (UnsupportedSigVerGroup label)
      Pure ->
        SigVerGroup
          <$> object .: Keys.parameterSet
          <*> explicitParseField (listParser parseSigVer) object Keys.tests
      Prehashed algorithm ->
        PrehashSigVerGroup
          <$> object .: Keys.parameterSet
          <*> pure algorithm
          <*> explicitParseField (listParser parseSigVer) object Keys.tests

parseSigVer :: Value -> Parser SigVerCase
parseSigVer = withObject Labels.sigVerCase $ \object ->
  SigVerCase
    <$> object .: Keys.tcId
    <*> hex object Keys.pk
    <*> hex object Keys.message
    <*> hex object Keys.context
    <*> hex object Keys.signature
    <*> object .: Keys.testPassed

load :: FromJSON g => FilePath -> IO [g]
load path = do
  parsed <- eitherDecodeFileStrict' path
  either (fail . Errors.parse path) (\(Vectors groups) -> pure groups) parsed

keyGenGroups :: FilePath -> IO [KeyGenGroup]
keyGenGroups = load

encapDecapGroups :: FilePath -> IO [EncapDecapGroup]
encapDecapGroups = load

sigKeyGenGroups :: FilePath -> IO [SigKeyGenGroup]
sigKeyGenGroups = load

sigGenGroups :: FilePath -> IO [SigGenGroup]
sigGenGroups = load

sigVerGroups :: FilePath -> IO [SigVerGroup]
sigVerGroups = load
