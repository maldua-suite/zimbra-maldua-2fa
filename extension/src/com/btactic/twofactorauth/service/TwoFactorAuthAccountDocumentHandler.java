/*
 * ***** BEGIN LICENSE BLOCK *****
 * Maldua Zimbra 2FA Extension
 * Copyright (C) 2026 BTACTIC,S.C.C.L.
 *
 * This program is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free Software Foundation,
 * version 2 of the License.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
 * without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
 * See the GNU General Public License for more details.
 * You should have received a copy of the GNU General Public License along with this program.
 * If not, see <https://www.gnu.org/licenses/>.
 * ***** END LICENSE BLOCK *****
 */
package com.btactic.twofactorauth.service;

import java.util.Map;

import com.zimbra.common.service.ServiceException;
import com.zimbra.common.soap.Element;
import com.zimbra.cs.account.Account;
import com.zimbra.cs.service.account.AccountDocumentHandler;
import com.zimbra.soap.ZimbraSoapContext;

/**
 * Base for self-service 2FA requests that must act on the session account only.
 */
public abstract class TwoFactorAuthAccountDocumentHandler extends AccountDocumentHandler {

    @Override
    public final Element handle(Element request, Map<String, Object> context) throws ServiceException {
        ZimbraSoapContext zsc = getZimbraSoapContext(context);
        Account account = getSelfAccount(zsc);
        return handleForAccount(request, context, zsc, account);
    }

    private Account getSelfAccount(ZimbraSoapContext zsc) throws ServiceException {
        if (zsc.isDelegatedRequest()) {
            throw ServiceException.PERM_DENIED(
                    "two-factor authentication requests act on the account of the session only");
        }
        return AccountDocumentHandler.getRequestedAccount(zsc);
    }

    protected abstract Element handleForAccount(Element request, Map<String, Object> context,
            ZimbraSoapContext zsc, Account account) throws ServiceException;
}
