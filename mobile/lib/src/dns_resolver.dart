import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';

/// Lab DNS server used for the app's fresh re-resolution (the phone's gateway
/// in the lab network). Override with --dart-define=LAB_DNS_SERVER=...
const String defaultLabDnsServer = String.fromEnvironment(
  'LAB_DNS_SERVER',
  defaultValue: '192.168.88.1',
);

Future<String?> resolveIpv4ViaDns(
  String domain,
  String dnsServer, {
  Duration timeout = const Duration(seconds: 2),
}) async {
  if (InternetAddress.tryParse(dnsServer) == null) return null;
  final builder = BytesBuilder(copy: false);
  final id = Random().nextInt(0xffff);
  builder.add([id >> 8, id & 0xff, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
  for (final label in domain.split('.')) {
    final bytes = utf8.encode(label);
    if (bytes.isEmpty || bytes.length > 63) return null;
    builder.add([bytes.length]);
    builder.add(bytes);
  }
  builder.add([0, 0, 1, 0, 1]); // QTYPE A, QCLASS IN
  final query = builder.toBytes();

  late RawDatagramSocket socket;
  try {
    socket = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
  } catch (_) {
    return null;
  }
  final completer = Completer<String?>();
  Timer? timer;
  late StreamSubscription<RawSocketEvent> sub;

  void finish(String? result) {
    if (!completer.isCompleted) completer.complete(result);
    timer?.cancel();
    sub.cancel();
    socket.close();
  }

  sub = socket.listen((event) {
    if (event != RawSocketEvent.read) return;
    final datagram = socket.receive();
    if (datagram == null) return;
    final data = datagram.data;
    if (data.length < 12) return;
    if (((data[0] << 8) | data[1]) != id) return;
    final rcode = data[3] & 0x0f;
    final ancount = (data[6] << 8) | data[7];
    if (rcode != 0 || ancount == 0) {
      finish(null);
      return;
    }
    var offset = 12;
    offset = _skipName(data, offset);
    if (offset + 4 > data.length) {
      finish(null);
      return;
    }
    offset += 4; // QTYPE + QCLASS
    for (var i = 0; i < ancount; i++) {
      offset = _skipName(data, offset);
      if (offset + 10 > data.length) {
        finish(null);
        return;
      }
      final type = (data[offset] << 8) | data[offset + 1];
      final rdlen = (data[offset + 8] << 8) | data[offset + 9];
      offset += 10;
      if (offset + rdlen > data.length) {
        finish(null);
        return;
      }
      if (type == 1 && rdlen == 4) {
        finish(
          '${data[offset]}.${data[offset + 1]}.${data[offset + 2]}.${data[offset + 3]}',
        );
        return;
      }
      offset += rdlen;
    }
    finish(null);
  });
  timer = Timer(timeout, () => finish(null));
  try {
    socket.send(query, InternetAddress(dnsServer), 53);
  } catch (_) {
    finish(null);
  }
  return completer.future;
}

int _skipName(Uint8List data, int offset) {
  var current = offset;
  while (current < data.length) {
    final len = data[current];
    if (len == 0) return current + 1;
    if ((len & 0xc0) == 0xc0) return current + 2;
    current += 1 + len;
  }
  return current;
}

/// HTTP client that resolves the lab API hostname with a fresh DNS query to
/// [dnsServer] instead of relying on the phone OS DNS cache. Falls back to the
/// normal resolver if the fresh query fails.
http.Client createLabHttpClient({
  required String apiHost,
  String dnsServer = defaultLabDnsServer,
}) {
  final io = HttpClient();
  io.connectionFactory = (uri, proxyHost, proxyPort) async {
    if (proxyHost == null &&
        uri.host == apiHost &&
        InternetAddress.tryParse(uri.host) == null) {
      final ip = await resolveIpv4ViaDns(uri.host, dnsServer);
      if (ip != null) {
        if (uri.scheme == 'https') {
          final socketFuture = Socket.connect(ip, uri.port).then(
            (socket) => SecureSocket.secure(
              socket,
              host: uri.host,
              context: SecurityContext.defaultContext,
            ),
          );
          return ConnectionTask.fromSocket(socketFuture, () {});
        }
        return ConnectionTask.fromSocket(Socket.connect(ip, uri.port), () {});
      }
    }
    return Socket.startConnect(uri.host, uri.port);
  };
  return IOClient(io);
}
