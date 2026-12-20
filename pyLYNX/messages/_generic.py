import abc
from abc import ABC


class EulynxGeneric:
    protocol_type = bytes.fromhex('00')

    @classmethod
    def _pdi_version_check(cls, sender_id: str, receiver_id: str, pdi_version:int) -> bytes:
        message = cls.protocol_type
        message += bytes.fromhex('2400')

        # sender Identifier
        sender_id = sender_id.encode('iso8859-1')
        message += sender_id + ((20 - len(sender_id)) * bytes.fromhex('5f'))

        # receiver Identifier
        receiver = receiver_id.encode('iso8859-1')
        message += receiver + ((20 - len(receiver)) * bytes.fromhex('5f'))

        assert 0x01 <= pdi_version <= 0xFE, "Per Eu.SCI-XX.PDI.76, Values from 0x01 to 0xFE are valid for PDI Version"
        message += pdi_version.to_bytes(1)

        return message

    @classmethod
    def initialization_request(cls, sender_id: str, receiver_id: str) -> bytes:
        message = cls.protocol_type
        message += bytes.fromhex('2100')

        # sender Identifier
        sender_id = sender_id.encode('iso8859-1')
        message += sender_id + ((20 - len(sender_id)) * bytes.fromhex('5f'))

        # receiver Identifier
        receiver = receiver_id.encode('iso8859-1')
        message += receiver + ((20 - len(receiver)) * bytes.fromhex('5f'))

        return message

class EulynxGenericParser(ABC):
    __metaclass__ = abc.ABCMeta

    @abc.abstractmethod
    def parse_message(self, message: bytes) -> bool:
        """
        parse a EULYNX message

        :param message EULYNX message as byte array

        :return: True if the message could be parsed successfully, otherwise False
        """
        return False