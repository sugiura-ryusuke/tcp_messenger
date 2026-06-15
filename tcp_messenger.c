/* SPDX-License-Identifier: MIT */
/*
 * @file			tcp_messenger.c
 * @brief			TCP Messenger
 * @author			Sugiura Ryusuke <https://github.com/sugiura-ryusuke>
 * @date			2026/06/15
 *
 *
 * << How to build on Ubuntu / Cygwin >>
 *
 * $ gcc tcp_messenger.c -o tcp_messenger
 *
 *
 * << How to Use >>
 *
 * (Case 1) unicast transmission
 *
 *   [  Host A (IP address: 172.31.16.100)  ] <<==================>> [  Host B (IP address: 172.31.16.200)  ]
 *
 *   $ ./tcp_messenger -r 172.31.16.200                              $ ./tcp_messenger -s
 *
 *
 * (Case 2) receive message sent by netcat
 *
 *   [  Host A (IP address: 172.31.16.100)  ] ====================>> [  Host B (IP address: 172.31.16.200)  ]
 *
 *   $ echo "abc" | nc -w 1 172.31.16.200 10000                      $ ./tcp_messenger -s
 *
 *
 * (Case 3) send message to netcat TCP server
 *
 *   [  Host A (IP address: 172.31.16.100)  ] <<==================>> [  Host B (IP address: 172.31.16.200)  ]
 *
 *   $ ./tcp_messenger -r 172.31.16.200                              $ nc -l -p 10000
 *
 *
 * - Text entered via standard input are output to the other host's standard output.
 *
 * - To specify a port number (default: 10000), use the -p option.
 *   $ ./tcp_messenger -r 172.31.16.200 -p 20000
 *
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <poll.h>
#include <signal.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#if 1
#define ERROR_LOG(fmt, ...) \
	do { \
		(void)printf("[ERROR] %s(%d) "fmt"\n", __func__, __LINE__, ##__VA_ARGS__); \
		(void)fflush(stdout); \
	} while(0)
#else
#define ERROR_LOG(fmt, ...)
#endif

#if 1
#define WARN_LOG(fmt, ...) \
	do { \
		(void)printf("[WARN]  %s(%d) "fmt"\n", __func__, __LINE__, ##__VA_ARGS__); \
		(void)fflush(stdout); \
	} while(0)
#else
#define WARN_LOG(fmt, ...)
#endif

#if 0
#define INFO_LOG(fmt, ...) \
	do { \
		(void)printf("[INFO]  %s(%d) "fmt"\n", __func__, __LINE__, ##__VA_ARGS__); \
		(void)fflush(stdout); \
	} while(0)
#else
#define INFO_LOG(fmt, ...)
#endif

#if 0
#define DEBUG_LOG(fmt, ...) \
	do { \
		(void)printf("[DEBUG] %s(%d) "fmt"\n", __func__, __LINE__, ##__VA_ARGS__); \
		(void)fflush(stdout); \
	} while(0)
#else
#define DEBUG_LOG(fmt, ...)
#endif

#if 0
#define TRACE_LOG(fmt, ...) \
	do { \
		(void)printf("[TRACE] %s(%d) "fmt"\n", __func__, __LINE__, ##__VA_ARGS__); \
		(void)fflush(stdout); \
	} while(0)
#else
#define TRACE_LOG(fmt, ...)
#endif

#define PRINT(fmt, ...) \
	do { \
		(void)printf(fmt, ##__VA_ARGS__); \
		(void)fflush(stdout); \
	} while(0)

/** maximum message size (recommended not to exceed the MTU size)  メッセージの最大長 */
#define MESSAGE_SIZE 1280

/** Server mode  サーバーモード */
static int server_mode = 0;

/** remote IP address  クライアントモードで動作する際の接続先アドレス */
static struct in_addr remote_addr = { INADDR_ANY };

/** port number  ポート番号(1-65535) */
static uint16_t port_no = 10000;

/** process termination flag  プロセス停止フラグ */
static volatile sig_atomic_t process_termination = 0;

/** signal number that process received  プロセスが受信したシグナルの番号 */
static volatile sig_atomic_t process_signum = 0;

static void signal_handler(int signum, siginfo_t *info, void *ucontext);
static int register_signal_handler(const int *signum, size_t count, void (*handler)(int sig, siginfo_t *info, void *ucontext), unsigned int flags);
static int create_timer(uint32_t time, int *p_sock);
static int create_ipv4_tcp_server_socket(struct in_addr addr, in_port_t port, int backlog, int *p_sock);
static int accept_ipv4_tcp_socket(int sock_listen, int *p_sock_connect, struct in_addr *p_addr, in_port_t *p_port);
static int create_ipv4_tcp_client_socket(struct in_addr addr, in_port_t port, int timeout, int *p_sock);
static int receive_ipv4_tcp(int sock, void *buffer, size_t size, ssize_t *p_rsize);
static int send_ipv4_tcp(int sock, const void *data, size_t len, ssize_t *p_ssize);
static int wait_for_events(struct pollfd *fds, nfds_t nfds, int timeout);
static int send_file_to_inet_tcp(int fd, int sock);
static int print_received_inet_tcp(int sock);
static int server_mode_main(void);
static int client_mode_main(void);
static void print_usage(void);
static int parse_opts(int argc, char *argv[], int *p_retcode);

/**
 * @brief the signal-handling function  シグナルハンドラ
 *
 * @param[in] signum    signal number of signal  シグナルの番号
 * @param[in] info      siginfo_t structure  siginfo_t構造体へのポインタ
 * @param[in] ucontext  ucontext_t structure  ucontext_t構造体へのポインタ
 * @return none  なし
 */
static void signal_handler(int signum, siginfo_t *info __attribute__((__unused__)), void *ucontext __attribute__((__unused__)))
{
	/* SIG30-C. Call only asynchronous-safe functions within signal handlers  */

	/* SIG31-C. Do not access shared objects in signal handlers */
	if (process_termination == 0) {
		process_termination = 1;
		process_signum = (sig_atomic_t)signum;
	}
}

/**
 * @brief register a signal handler  シグナルハンドラの登録
 *
 * @param[in] signum   the list of signals (except SIGKILL and SIGSTOP)  シグナルの集合
 * @param[in] count    the number of the signals  シグナルの個数
 * @param[in] handler  the signal-handling function for signum  シグナルハンドラ
 * @param[in] flags    a set of flags which modify the behavior of the signal  シグナルハンドラの動作を規定するフラグ
 * @retval 0   success  成功
 * @retval -1  failure  失敗
 */
static int register_signal_handler(const int *signum, size_t count, void (*handler)(int sig, siginfo_t *info, void *ucontext), unsigned int flags)
{
	int result = 0;
	struct sigaction sa = { 0 };
	size_t i;
	int ret;
	int err;

	if (signum == NULL) {
		ERROR_LOG("signum is NULL.");
		return -1;
	}

	sa.sa_sigaction = handler;
	sa.sa_flags = (int)(SA_SIGINFO | flags);

	ret = sigemptyset(&sa.sa_mask);
	if (ret != 0) {
		err = errno;
		ERROR_LOG("sigemptyset() failed. err(%d)", err);
		result = -1;
	}
	else {
		for (i = 0; i < count; i++) {
			ret = sigaction(signum[i], &sa, NULL);
			if (ret != 0) {
				err = errno;
				ERROR_LOG("sigaction() failed. signum(%d) err(%d)", signum[i], err);
				result = -1;
			}
		}
	}

	return result;
}

/**
 * @brief create a timer descriptor  タイマーディスクリプタ生成
 *
 * @param[in]  time    interval time (in ms)  タイマ―の周期起動時間(ミリ秒)
 * @param[out] p_sock  timer descriptor       タイマーディスクリプタ
 * @retval 0   success  成功
 * @retval -1  failure  失敗
 */
static int create_timer(uint32_t time, int *p_sock)
{
	int result = 0;
	int sock = -1;
	uint32_t sec;
	uint32_t msec;
	time_t tv_sec;
	long tv_nsec;
	struct itimerspec new_value;
	int ret;
	int err;

	if (p_sock == NULL) {
		ERROR_LOG("p_sock is NULL.");
		return -1;
	}

	sock = timerfd_create(CLOCK_MONOTONIC, 0);
	if (sock == -1) {
		err = errno;
		ERROR_LOG("timerfd_create() failed. (%d)", err);
		result = -1;
	}
	else {
		sec = time / 1000;
		msec = time - sec * 1000;

		tv_sec = (time_t)sec;
		tv_nsec = (long)(msec * 1000000);

		new_value.it_interval.tv_sec = tv_sec;
		new_value.it_interval.tv_nsec = tv_nsec;
		new_value.it_value.tv_sec = tv_sec;
		new_value.it_value.tv_nsec = tv_nsec;

		ret = timerfd_settime(sock, 0, &new_value, NULL);
		if (ret != 0) {
			err = errno;
			ERROR_LOG("timerfd_settime() failed. (%d)", err);
			result = -1;
		}

		if (result == 0) {
			*p_sock = sock;
		}
		else {
			(void)close(sock);
		}
	}

	return result;
}

/**
 * @brief create a IPv4 TCP server socket  IPv4プロトコルのTCPサーバーソケット生成
 *
 * @param[in]  addr     IPv4 address  IPv4アドレス
 * @param[in]  port     port number  ポート番号(1-65535)
 * @param[in]  backlog  the maximum length which the queue of pending connections for socket  ソケットへの接続待ちキューの最大長
 * @param[out] p_sock   TCP listener socket  TCPリスナーソケット
 * @retval 0   success  成功
 * @retval -1  failure  失敗
 */
static int create_ipv4_tcp_server_socket(struct in_addr addr, in_port_t port, int backlog, int *p_sock)
{
	int result = 0;
	int sock = -1;
	int reuse = 1;
	struct sockaddr_in s_in = { 0 };
	int ret;
	int err;

	if (p_sock == NULL) {
		ERROR_LOG("p_sock is NULL.");
		return -1;
	}

	sock = socket(AF_INET, (int)SOCK_STREAM, 0);
	if (sock == -1) {
		err = errno;
		ERROR_LOG("socket() failed. errno(%d)", err);
		result = -1;
	}
	else {
		ret = setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, (socklen_t)sizeof(reuse));
		if (ret != 0) {
			err = errno;
			ERROR_LOG("setsockopt(SO_REUSEADDR) failed. err(%d)", err);
			result = -1;
		}
		else {
			s_in.sin_family = AF_INET;
			s_in.sin_addr = addr;
			s_in.sin_port = port;

			ret = bind(sock, (struct sockaddr*)&s_in, sizeof(s_in));
			if (ret != 0) {
				err = errno;
				ERROR_LOG("bind() failed. err(%d)", err);
				result = -1;
			}
			else {
				ret = listen(sock, backlog);
				if (ret != 0) {
					err = errno;
					ERROR_LOG("listen() failed. err(%d)", err);
					result = -1;
				}
			}
		}

		if (result == 0) {
			*p_sock = sock;
		}
		else {
			(void)close(sock);
		}
	}

	return result;
}

/**
 * @brief accept a connection on a IPv4 TCP server socket  IPv4プロトコルのTCPサーバーソケットへの接続受け付け
 *
 * @param[in]  sock_listen     TCP listener socket  TCPリスナーソケット
 * @param[out] p_sock_connect  TCP socket  TCP通信用ソケット
 * @param[out] p_addr          client IPv4 address  クライアントのIPv4アドレス
 * @param[out] p_port          port number  ポート番号(1-65535)
 * @retval 0   success  成功
 * @retval -1  failure  失敗
 */
static int accept_ipv4_tcp_socket(int sock_listen, int *p_sock_connect, struct in_addr *p_addr, in_port_t *p_port)
{
	int result = 0;
	struct sockaddr_in s_in = { 0 };
	socklen_t s_in_len = sizeof(s_in);
	int sock;
	int err;

	if (p_sock_connect == NULL) {
		ERROR_LOG("p_sock_connect is NULL.");
		return -1;
	}

	sock = accept(sock_listen, (struct sockaddr*)&s_in, &s_in_len);
	if (sock == -1) {
		err = errno;
		switch (err) {
		case EAGAIN: /* Try again */
		case ENONET: /* Machine is not on the network */
		case EPROTO: /* Protocol error */
		case ENOPROTOOPT: /* Protocol not available */
		case EOPNOTSUPP: /* Operation not supported on transport endpoint */
		case ENETDOWN: /* Network is down */
		case ENETUNREACH: /* Network is unreachable */
		case EHOSTDOWN: /* Host is down */
		case EHOSTUNREACH: /* No route to host */
#if !defined(__linux__) && !defined(__CYGWIN__)
		case EWOULDBLOCK: /* Operation would block */
#endif
			/* do nothing */
			break;
		default:
			ERROR_LOG("accept() failed. err(%d)", err);
			result = -1;
			break;
		}
	}
	else {
		*p_sock_connect = sock;

		if (p_addr != NULL) {
			*p_addr = s_in.sin_addr;
		}
		if (p_port != NULL) {
			*p_port = s_in.sin_port;
		}
	}

	return result;
}

/**
 * @brief create a IPv4 TCP client socket and connect to a server  IPv4プロトコルのTCPクライアントソケットを生成してサーバーへ接続
 *
 * @param[in]  addr     remote IPv4 address  接続先のIPv4アドレス
 * @param[in]  port     port number  ポート番号(1-65535)
 * @param[in]  timeout  waiting time for connection in milliseconds  接続待ち時間(ミリ秒)
 * @param[out] p_sock   TCP socket  TCP通信用ソケット
 * @retval 0   success  成功
 * @retval -1  failure  失敗
 * @note Specifying a negative value in timeout means an infinite timeout  timeoutに負数を指定した場合はタイムアウトなし
 */
static int create_ipv4_tcp_client_socket(struct in_addr addr, in_port_t port, int timeout, int *p_sock)
{
	int result = 0;
	int sock = -1;
	struct sockaddr_in s_in = { 0 };
	int flags;
	struct pollfd fds = { 0 };
	int so_error = 0;
	socklen_t so_error_len = sizeof(so_error);
	int ret;
	int err;

	if (p_sock == NULL) {
		ERROR_LOG("p_sock is NULL.");
		return -1;
	}

	sock = socket(AF_INET, (int)SOCK_STREAM, 0);
	if (sock == -1) {
		err = errno;
		ERROR_LOG("socket() failed. errno(%d)", err);
		result = -1;
	}
	else {
		/* F_GETFL, F_SETFL - get/set file status flags
		 *   cf.) https://man7.org/linux/man-pages/man2/f_getfl.2const.html
		 */
		flags = fcntl(sock, F_GETFL);

		ret = fcntl(sock, F_SETFL, (flags | O_NONBLOCK));
		if (ret != 0) {
			err = errno;
			ERROR_LOG("fcntl(F_SETFL, O_NONBLOCK) failed. err(%d)", err);
			result = -1;
		}

		if (result == 0) {
			s_in.sin_family = AF_INET;
			s_in.sin_addr = addr;
			s_in.sin_port = port;

			ret = connect(sock, (struct sockaddr*)&s_in, sizeof(s_in));
			if (ret != 0) {
				err = errno;
				if (err == EINPROGRESS) { /* Operation now in progress (non-blocking mode) */
					fds.fd = sock;
					fds.events = POLLOUT;
					ret = poll(&fds, 1, timeout);
					switch (ret) {
					case -1:
						err = errno;
						if (err == EINTR) {
							INFO_LOG("poll() failed by interrupted system call.");
						}
						else {
							ERROR_LOG("poll() failed. err(%d)", err);
						}
						result = -1;
						break;

					case 0:
						/* poll() timed out */
						TRACE_LOG("poll() timed out.");
						result = -1;
						break;

					default:
						ret = getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_error, &so_error_len);
						if (ret != 0) {
							err = errno;
							ERROR_LOG("getsockopt(SO_ERROR) failed. err(%d)", err);
							result = -1;
						}
						else {
							if (so_error != 0) {
								if (so_error == ECONNREFUSED) { /* Connection refused */
									INFO_LOG("getsockopt(SO_ERROR): Connection refused.");
								}
								else {
									WARN_LOG("getsockopt(SO_ERROR): reason(%d)", so_error);
								}
								result = -1;
							}
						}
						break;
					}
				}
				else if (err == ECONNREFUSED) { /* Connection refused */
					INFO_LOG("connect() failed. Connection refused.");
					result = -1;
				}
				else {
					ERROR_LOG("connect() failed. err(%d)", err);
					result = -1;
				}
			}

			if (result == 0) {
				ret = fcntl(sock, F_SETFL, flags);
				if (ret != 0) {
					err = errno;
					ERROR_LOG("fcntl(F_SETFL) failed. err(%d)", err);
					result = -1;
				}
			}
		}

		if (result == 0) {
			*p_sock = sock;
		}
		else {
			(void)close(sock);
		}
	}

	return result;
}

/**
 * @brief receive data over IPv4 TCP socket  IPv4プロトコルのTCP通信用ソケットからデータを受信
 *
 * @param[in]  sock     TCP socket  TCP通信用ソケット
 * @param[out] buffer   receive buffer  受信バッファ
 * @param[in]  size     receive buffer size  受信バッファのサイズ
 * @param[out] p_rsize  the actual size of the received data  実際に受信したデータのサイズ
 * @retval 0   success  成功
 * @retval -1  failure  失敗
 * @retval -2  connection reset by peer  相手側による通信切断
 * @note the value of p_rsize is 0 when disconneted  接続切断を検知した場合はp_rsizeに0の値が返る
 */
static int receive_ipv4_tcp(int sock, void *buffer, size_t size, ssize_t *p_rsize)
{
	int result = 0;
	ssize_t rsize;
	int err;

	if (buffer == NULL) {
		ERROR_LOG("buffer is NULL.");
		return -1;
	}

	rsize = recv(sock, buffer, size, 0);
	if (rsize == -1) {
		err = errno;
		if (err == ECONNRESET) { /* Connection reset by peer */
			INFO_LOG("recv() failed, a peer sent RST packet.");
			result = -2;
		}
		else {
			ERROR_LOG("recv() failed. err(%d)", err);
			result = -1;
		}
	}
	else {
		if (p_rsize != NULL) {
			*p_rsize = rsize;
		}
	}

	return result;
}

/**
 * @brief send data over IPv4 TCP socket  IPv4プロトコルのTCP通信用ソケットからデータを送信
 *
 * @param[in]  sock     TCP socket  TCP通信用ソケット
 * @param[in]  data     the data to be transmitted  送信するデータ
 * @param[in]  len      length of the data to be transmitted  送信するデータのサイズ
 * @param[out] p_ssize  the actual size of the data sent  実際に送信したデータのサイズ
 * @retval 0   success  成功
 * @retval -1  failure  失敗
 */
static int send_ipv4_tcp(int sock, const void *data, size_t len, ssize_t *p_ssize)
{
	int result = 0;
	ssize_t ssize;
	int err;

	if (data == NULL) {
		ERROR_LOG("data is NULL.");
		return -1;
	}

	ssize = send(sock, data, len, 0);
	if (ssize == -1) {
		err = errno;
		ERROR_LOG("send() failed. err(%d)", err);
		result = -1;
	}
	else {
		if (p_ssize != NULL) {
			*p_ssize = ssize;
		}
	}

	return result;
}

/**
 * @brief wait for poll event  pollイベント待ち
 *
 * @param[in]  fds      the set of file descriptors  ファイルディスクリプタの集合
 * @param[in]  nfds     the number of file descriptors  ファイルディスクリプタの個数
 * @param[in]  timeout  timeout value in milliseconds  タイムアウト値(ミリ秒)
 * @retval >0  the number of elements in fds whose revents fields have been set  イベントが発生したディスクリプタの個数
 * @retval 0   timeout  タイムアウト
 * @retval -1  failure  失敗
 */
static int wait_for_events(struct pollfd *fds, nfds_t nfds, int timeout)
{
	int result = 0;
	int ret;
	int err;

	if (fds == NULL) {
		ERROR_LOG("fds is NULL.");
		return -1;
	}

	ret = poll(fds, nfds, timeout);
	switch (ret) {
	case -1:
		err = errno;
		if (err == EINTR) {
			INFO_LOG("poll() failed by interrupted system call.");
		}
		else {
			ERROR_LOG("poll() failed. err(%d)", err);
			result = -1;
		}
		break;

	case 0:
		/* poll() timed out */
		TRACE_LOG("poll() timed out.");
		break;

	default:
		result = ret;
		break;
	}

	return result;
}

/**
 * @brief send a file data over TCP socket  ファイルのデータをTCP通信用ソケットから送信
 *
 * @param[in]  fd    file descriptor  ファイルディスクリプタ
 * @param[in]  sock  TCP socket  TCP通信用ソケット
 * @retval 0   success  成功
 * @retval -1  failure  失敗
 */
static int send_file_to_inet_tcp(int fd, int sock)
{
	int result = 0;
	uint8_t buffer[MESSAGE_SIZE + 1] = { 0 };
	ssize_t rsize;
	size_t len;
	int ret;
	int err;

	rsize = read(fd, buffer, sizeof(buffer) - 1);
	if (rsize < 0) {
		err = errno;
		ERROR_LOG("read() failed. err(%d)", err);
		result = -1;
	}
	else {
		len = strlen((char*)buffer);
		if ((len > 0) && (len < sizeof(buffer))) {
			/*
			 *  before                                after
			 * { 'A',  'B',  'C',  '\n',  '\0' } ==> { 'A',  'B',  'C',  '\n',  '\0' }
			 * { 'A',  'B',  '\r', '\n',  '\0' } ==> { 'A',  'B',  '\n', '\0',  '\0' }
			 * { 'A',  'B',  'C',  '\0',  '\0' } ==> { 'A',  'B',  'C',  '\n',  '\0' }
			 * { 'A',  'B',  'C',  'D',   '\0' } ==> { 'A',  'B',  'C',  '\n',  '\0' }
			 */
			if (buffer[len - 1] == '\n') {
				if ((len >= 2) && (buffer[len - 2] == '\r')) {
					buffer[len - 2] = '\n';
					buffer[len - 1] = '\0';
				}
			}
			else {
				if (len < sizeof(buffer) - 1) {
					buffer[len] = '\n';
				}
				else {
					buffer[len - 1] = '\n';
				}
			}

			if (sock != -1) {
				ret = send_ipv4_tcp(sock, buffer, strlen((char*)buffer), NULL);
				if (ret != 0) {
					ERROR_LOG("send_ipv4_tcp() failed.");
					result = -1;
				}
			}
		}
	}

	return result;
}

/**
 * @brief receive and display data over TCP socket  TCP通信用ソケットからデータを受信して表示
 *
 * @param[in]  sock  TCP socket  TCP通信用ソケット
 * @retval 0   success  成功
 * @retval -1  failure  失敗
 * @retval -2  disconneted  通信切断
 */
static int print_received_inet_tcp(int sock)
{
	int result = 0;
	uint8_t buffer[MESSAGE_SIZE + 1] = { 0 };
	ssize_t rsize = 0;
	int ret;

	ret = receive_ipv4_tcp(sock, buffer, sizeof(buffer) - 1, &rsize);
	if (ret == -1) {
		ERROR_LOG("receive_ipv4_tcp() failed.");
		result = -1;
	}
	else if ((ret == -2) || (rsize == 0)) {
		result = -2;
	}
	else {
		buffer[sizeof(buffer) - 1] = '\0';
		PRINT("%s", buffer);
	}

	return result;
}

/**
 * @brief Server Mode main function  Server Mode のメイン関数
 *
 * @param[in]  none  なし
 * @retval EXIT_SUCCESS  success  成功
 * @retval EXIT_FAILURE  failure  失敗
 */
static int server_mode_main(void)
{
	int result = EXIT_SUCCESS;
	int main_thread_stop = 0;
	int sock_listen = -1;
	int sock_client = -1;
	struct pollfd fds[3] = { 0 };
	struct in_addr client_addr = { INADDR_ANY };
	char client_addr_str[INET_ADDRSTRLEN];
	int ret;

	ret = create_ipv4_tcp_server_socket((struct in_addr){ INADDR_ANY }, htons(port_no), 1, &sock_listen);
	if (ret != 0) {
		ERROR_LOG("create_ipv4_tcp_server_socket() failed.");
		result = EXIT_FAILURE;
	}

	if (result == EXIT_SUCCESS) {
		fds[0].fd = fileno(stdin);
		fds[0].events = POLLIN;
		fds[1].fd = sock_listen;
		fds[1].events = POLLIN;
		fds[2].fd = -1;
		fds[2].events = 0;

		while (main_thread_stop == 0) {
			ret = wait_for_events(fds, 3, 1000);
			if (ret == -1) {
				break;
			}
			else if (ret > 0) {
				if ((fds[0].revents & POLLIN) != 0) {
					ret = send_file_to_inet_tcp(fds[0].fd, sock_client);
					if (ret != 0) {
						ERROR_LOG("send_file_to_inet_tcp() failed.");
					}
				}
				if ((fds[1].revents & POLLIN) != 0) {
					sock_client = -1;
					ret = accept_ipv4_tcp_socket(fds[1].fd, &sock_client, &client_addr, NULL);
					if (ret != 0) {
						ERROR_LOG("accept_ipv4_tcp_socket() failed.");
					}
					else {
						if (sock_client != -1) {
							memset(client_addr_str, 0, sizeof(client_addr_str));
							(void)inet_ntop(AF_INET, &client_addr, client_addr_str, sizeof(client_addr_str));
							client_addr_str[INET_ADDRSTRLEN - 1] = '\0';
							PRINT("*** Connected. (%s)\n", client_addr_str);
							fds[1].fd = -1;
							fds[1].events = 0;
							fds[2].fd = sock_client;
							fds[2].events = POLLIN;
						}
					}
				}
				if ((fds[2].revents & POLLIN) != 0) {
					ret = print_received_inet_tcp(fds[2].fd);
					if (ret == -1) {
						ERROR_LOG("print_received_inet_tcp() failed.");
					}
					else if (ret == -2) {
						(void)close(sock_client);
						sock_client = -1;
						PRINT("*** Disconnected. (%s)\n", client_addr_str);
						fds[1].fd = sock_listen;
						fds[1].events = POLLIN;
						fds[2].fd = -1;
						fds[2].events = 0;
					}
					else {
						/* do nothing */
					}
				}
			}
			else {
				/* do nothing */
			}

			if (process_termination != 0) {
				INFO_LOG("signal received. signum(%d)", process_signum);
				main_thread_stop = 1;
			}
		}
	}

	if (sock_client != -1) {
		(void)close(sock_client);
	}
	if (sock_listen != -1) {
		(void)close(sock_listen);
	}

	return result;
}

/**
 * @brief Client Mode main function  Client Mode のメイン関数
 *
 * @param[in]  none  なし
 * @retval EXIT_SUCCESS  success  成功
 * @retval EXIT_FAILURE  failure  失敗
 */
static int client_mode_main(void)
{
	int result = EXIT_SUCCESS;
	int main_thread_stop = 0;
	int sock_timer = -1;
	int sock_client = -1;
	struct pollfd fds[3] = { 0 };
	ssize_t rsize;
	uint64_t timer_count;
	int ret;
	int err;

	ret = create_timer(500, &sock_timer);
	if (ret == -1) {
		ERROR_LOG("create_timer() failed.");
		result = EXIT_FAILURE;
	}

	if (result == EXIT_SUCCESS) {
		fds[0].fd = fileno(stdin);
		fds[0].events = POLLIN;
		fds[1].fd = sock_timer;
		fds[1].events = POLLIN;
		fds[2].fd = -1;
		fds[2].events = 0;

		while (main_thread_stop == 0) {
			ret = wait_for_events(fds, 3, 1000);
			if (ret == -1) {
				break;
			}
			else if (ret > 0) {
				if ((fds[0].revents & POLLIN) != 0) {
					ret = send_file_to_inet_tcp(fds[0].fd, sock_client);
					if (ret != 0) {
						ERROR_LOG("send_file_to_inet_tcp() failed.");
					}
				}
				if ((fds[1].revents & POLLIN) != 0) {
					rsize = read(fds[1].fd, &timer_count, sizeof(timer_count));
					if (rsize == -1) {
						err = errno;
						ERROR_LOG("read() failed. err(%d)", err);
						result = -1;
					}
					else {
						if (sock_client == -1) {
							ret = create_ipv4_tcp_client_socket(remote_addr, htons(port_no), 100, &sock_client);
							if (ret == 0) {
								PRINT("*** Connected.\n");
								fds[2].fd = sock_client;
								fds[2].events = POLLIN;
							}
						}
					}
				}
				if ((fds[2].revents & POLLIN) != 0) {
					ret = print_received_inet_tcp(fds[2].fd);
					if (ret == -1) {
						ERROR_LOG("print_received_inet_tcp() failed.");
					}
					else if (ret == -2) {
						(void)close(sock_client);
						sock_client = -1;
						PRINT("*** Disconnected.\n");
						fds[2].fd = -1;
						fds[2].events = 0;
					}
					else {
						/* do nothing */
					}
				}
			}
			else {
				/* do nothing */
			}

			if (process_termination != 0) {
				INFO_LOG("signal received. signum(%d)", process_signum);
				main_thread_stop = 1;
			}
		}
	}

	if (sock_client != -1) {
		(void)close(sock_client);
	}
	if (sock_timer != -1) {
		(void)close(sock_timer);
	}

	return result;
}

/**
 * @brief show details of command-line options  コマンドラインオプションの詳細表示
 *
 * @param[in]  none  なし
 * @return none  なし
 */
static void print_usage(void)
{
	PRINT("Usage: tcp_messenger [options]\n");
	PRINT("Options:\n");
	PRINT("  -s, --server          Server mode\n");
	PRINT("  -r, --remote=<addr>   Remote IP address\n");
	PRINT("  -p, --port=<number>   Port number (1-65535)\n");
	PRINT("      --help            Show this message and quit\n");
}

/**
 * @brief parse command-line options  コマンドラインオプション解析
 *
 * @param[in]  argc  the number of command-line arguments  コマンドライン引数の個数
 * @param[in]  argv  array of command-line argument strings  コマンドライン引数の集合
 * @param[out] p_retcode  return code of process  プロセスのリターンコード
 * @retval 0   execute process  プロセス実行
 * @retval -1  terminate process  プロセス終了
 */
static int parse_opts(int argc, char *argv[], int *p_retcode)
{
	int result = 0;
	struct in_addr addr;
	unsigned long port = 0;
	char *end = NULL;
	int c;
	int ret;

	const struct option opts[] = {
		/*	name			has_arg			flag			val			*/
		{	"server",		0,				NULL,			's'			},
		{	"remote",		1,				NULL,			'r'			},
		{	"port",			1,				NULL,			'p'			},
		{	"help",			0,				NULL,			'h'			},
		{	NULL,			0,				NULL,			0			}
	};

	if (p_retcode == NULL) {
		return -1;
	}

	while (1) {
		c = getopt_long(argc, argv, "sr:p:", opts, NULL);

		if (c == -1) {
			break;
		}

		switch (c) {
		case 's':
			/* Server mode */
			server_mode = 1;
			break;

		case 'r':
			/* remote IP address */
			ret = inet_pton(AF_INET, optarg, &addr);
			if (ret != 1) {
				ERROR_LOG("remote(%s) is not a IPv4 address.", optarg);
				result = -1;
			}
			else {
				remote_addr = addr;
			}
			break;

		case 'p':
			/* Port number (1-65535) */
			port = strtoul(optarg, &end, 10);
			if ((end != NULL) && (*end != '\0')) {
				ERROR_LOG("port(%s) is not a number.", optarg);
				result = -1;
			}
			else if ((port < 1) || (port > 65535)) {
				ERROR_LOG("option 'port' be between 1 and 65535.");
				result = -1;
			}
			else {
				port_no = (uint16_t)port;
			}
			break;

		case 'h':
			/* Help */
			print_usage();
			*p_retcode = EXIT_SUCCESS;
			result = -1;
			break;

		default:
			print_usage();
			*p_retcode = EXIT_FAILURE;
			result = -1;
			break;
		}

		if (result != 0) {
			break;
		}
	}

	return result;
}

/**
 * @brief main function  メイン関数
 *
 * @param[in]  argc  the number of command-line arguments  コマンドライン引数の個数
 * @param[in]  argv  array of command-line argument strings  コマンドライン引数の集合
 * @retval EXIT_SUCCESS  success  成功
 * @retval EXIT_FAILURE  failure  失敗
 */
int main(int argc, char *argv[])
{
	int result = EXIT_SUCCESS;
	const int signum[3] = { SIGINT, SIGPIPE, SIGTERM };
	int ret;

	ret = parse_opts(argc, argv, &result);
	if (ret != 0) {
		return result;
	}

	ret = register_signal_handler(signum, 3, signal_handler, SA_RESTART);
	if (ret != 0) {
		ERROR_LOG("register_signal_handler() failed.");
		result = EXIT_FAILURE;
	}
	else {
		if (server_mode) {
			result = server_mode_main();
		}
		else {
			result = client_mode_main();
		}
	}

	return result;
}

