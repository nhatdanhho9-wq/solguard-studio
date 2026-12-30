use anchor_lang::prelude::*;
use anchor_spl::token::Token;
use anchor_spl::token_2022;

declare_id!("SoLGuardBench008A1111111111111111111111111");

#[program]
pub mod t2022_hook_insecure {
    use super::*;

    pub fn execute_hook_transfer(ctx: Context<HookTransfer>, amount: u64, decimals: u8) -> Result<()> {
        let _hook_cfg = TransferHook::default();
        token_2022::transfer_checked(
            CpiContext::new(
                ctx.accounts.token_program.to_account_info(),
                token_2022::TransferChecked {
                    from: ctx.accounts.from.to_account_info(),
                    mint: ctx.accounts.mint.to_account_info(),
                    to: ctx.accounts.to.to_account_info(),
                    authority: ctx.accounts.authority.to_account_info(),
                },
            ),
            amount,
            decimals,
        )?;
        Ok(())
    }
}

#[derive(Accounts)]
pub struct HookTransfer<'info> {
    pub authority: Signer<'info>,
    /// CHECK: verified externally
    pub from: AccountInfo<'info>,
    /// CHECK: verified externally
    pub to: AccountInfo<'info>,
    /// CHECK: verified externally
    pub mint: AccountInfo<'info>,
    pub token_program: Program<'info, Token>,
}
