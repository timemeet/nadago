import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

/// Nearby Connections carries one length-prefixed protobuf per TCP frame.
/// StreamIterator keeps TCP backpressure in place while the file sink is busy.
class FramedSocket {
  FramedSocket(this._socket) : _input = StreamIterator(_socket);

  static const maxFrameBytes = 2 * 1024 * 1024;
  final Socket _socket;
  final StreamIterator<Uint8List> _input;
  Uint8List _buffer = Uint8List(0);
  int _offset = 0;
  bool _closing = false;

  bool get closed => _closing;

  Future<Uint8List> read() async {
    final header = await _readExactly(4);
    final length = ByteData.sublistView(header).getUint32(0);
    if (length == 0 || length > maxFrameBytes) {
      throw const FormatException('Invalid Quick Share frame length');
    }
    return _readExactly(length);
  }

  Future<Uint8List> _readExactly(int length) async {
    final result = Uint8List(length);
    var written = 0;
    while (written < length) {
      if (_offset == _buffer.length) {
        final hasData = await _input.moveNext().timeout(
          const Duration(seconds: 45),
        );
        if (!hasData) throw const QuickSharePeerClosed();
        _buffer = _input.current;
        _offset = 0;
      }
      final available = _buffer.length - _offset;
      final required = length - written;
      final count = required < available ? required : available;
      result.setRange(written, written + count, _buffer, _offset);
      written += count;
      _offset += count;
    }
    return result;
  }

  Future<void> write(Uint8List bytes) async {
    if (_closing) throw const SocketException('Connection was closed');
    if (bytes.isEmpty || bytes.length > maxFrameBytes) {
      throw const FormatException('Cannot send frame of this size');
    }
    final packet = Uint8List(4 + bytes.length);
    ByteData.sublistView(packet).setUint32(0, bytes.length);
    packet.setRange(4, packet.length, bytes);
    _socket.add(packet);
    await _socket.flush().timeout(const Duration(seconds: 30));
  }

  Future<void> close() async {
    if (_closing) return;
    _closing = true;
    _socket.destroy();
    await _input.cancel();
  }
}

/// A clean end of the peer's TCP stream, distinct from a timeout or reset.
class QuickSharePeerClosed implements Exception {
  const QuickSharePeerClosed();
}
