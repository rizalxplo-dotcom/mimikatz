/*	Benjamin DELPY `gentilkiwi`
	https://blog.gentilkiwi.com
	benjamin@gentilkiwi.com
	Licence : https://creativecommons.org/licenses/by/4.0/
*/
#include "utils.h"
#include <io.h>
#include <fcntl.h>

void klog(FILE * logfile, PCWCHAR format, ...)
{
	if(logfile)
	{
		va_list args;
		va_start(args, format);
		vfwprintf(logfile, format, args);
		va_end(args);
		fflush(logfile);
	}
}

void klog_password(FILE * logfile, PUNICODE_STRING pPassword)
{
	int i = IS_TEXT_UNICODE_ODD_LENGTH | IS_TEXT_UNICODE_STATISTICS;
	if(pPassword->Buffer)
	{
		if(IsTextUnicode(pPassword->Buffer, pPassword->Length, &i))
			klog(logfile, L"%wZ", pPassword);
		else klog_hash(logfile, pPassword, TRUE);
			//for(i = 0; i < pPassword->Length; i++)
			//	klog(logfile, L"%02x ", ((LPCBYTE) pPassword->Buffer)[i]);
	}
}

void klog_hash(FILE * logfile, PUNICODE_STRING pHash, BOOLEAN withSpace)
{
	USHORT i;
	if(pHash->Buffer)
		for(i = 0; i < pHash->Length; i++)
			klog(logfile, L"%02x%s", ((LPCBYTE) pHash->Buffer)[i], withSpace ? " " : "");
}

void klog_sid(FILE * logfile, PSID pSid)
{
	LPWSTR stringSid;
	if(pSid && ConvertSidToStringSid(pSid, &stringSid))
	{
		klog(logfile, L"%s", stringSid);
		LocalFree(stringSid);
	}
}

FILE * klog_open_secure(LPCWSTR filename)
{
	HANDLE hFile;
	SECURITY_ATTRIBUTES sa;
	PSECURITY_DESCRIPTOR pSD = NULL;
	int fd;
	FILE *fp = NULL;

	// DACL: SYSTEM and Administrators get full access, nothing else
	if(ConvertStringSecurityDescriptorToSecurityDescriptor(
		L"D:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &pSD, NULL))
	{
		sa.nLength = sizeof(SECURITY_ATTRIBUTES);
		sa.lpSecurityDescriptor = pSD;
		sa.bInheritHandle = FALSE;

		hFile = CreateFile(filename, FILE_APPEND_DATA, FILE_SHARE_READ, &sa,
			OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
		if(hFile != INVALID_HANDLE_VALUE)
		{
			fd = _open_osfhandle((intptr_t)hFile, 0);
			if(fd != -1)
			{
				fp = _wfdopen(fd, L"a");
				if(!fp)
					_close(fd);
			}
			else
				CloseHandle(hFile);
		}
		LocalFree(pSD);
	}
	return fp;
}
